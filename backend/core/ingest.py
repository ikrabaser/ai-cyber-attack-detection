"""Sensörden gelen bir bulguyu olaya çevirir, panele yayınlar ve incelemeye sıraya koyar."""

import ipaddress
import logging

from django.conf import settings
from django.db import transaction

from . import audit, incidents, realtime
from .models import Event

log = logging.getLogger(__name__)

MAX_SUMMARY = 2000


class IngestError(ValueError):
    pass


def risk_level_for(score):
    if score >= settings.RISK_HIGH_THRESHOLD:
        return Event.Level.HIGH
    if score >= settings.RISK_MEDIUM_THRESHOLD:
        return Event.Level.MEDIUM
    return Event.Level.LOW


def _score(payload, name, required=False):
    value = payload.get(name)
    if value is None:
        if required:
            raise IngestError(f"{name} gerekli")
        return None
    try:
        value = float(value)
    except (TypeError, ValueError):
        raise IngestError(f"{name} sayı olmalı")
    if not 0.0 <= value <= 1.0:
        raise IngestError(f"{name} 0-1 aralığında olmalı")
    return value


def _lstm_sequence(payload):
    """LSTM kullanıldıysa gönderilen TAM pencere dizisi (bkz. sensor/client.py::build_event,
    core/explain.py::lstm_window_sensitivity) — yoksa None. Şekil kontrolü yapılır (liste, her
    öğe bir nesne, değerler sayı); dizi uzunluğunun modelin seq_len'i ile eşleşip eşleşmediği
    BURADA denetlenmez (ingest, hangi modelin kullanıldığını bilmek zorunda değil) — bu kontrol
    core/explain.py::lstm_window_sensitivity çağrıldığında (LstmModel.predict_proba üzerinden)
    yapılır."""
    seq = payload.get("lstm_sequence")
    if seq is None:
        return None
    if not isinstance(seq, list) or not seq:
        raise IngestError("lstm_sequence boş olmayan bir liste olmalı")
    cleaned = []
    for window in seq:
        if not isinstance(window, dict):
            raise IngestError("lstm_sequence içindeki her pencere bir nesne olmalı")
        try:
            cleaned.append({k: float(v) for k, v in window.items()})
        except (TypeError, ValueError):
            raise IngestError("lstm_sequence içindeki özellik değerleri sayı olmalı")
    return cleaned


def enqueue_investigation(event):
    """Aynı kaynak IP için bekleyen birden fazla inceleme görevi birikmesin."""
    from procrastinate.exceptions import AlreadyEnqueued

    from .tasks import investigate_event

    try:
        investigate_event.configure(queueing_lock=f"investigate:{event.source_ip}").defer(
            event_id=event.pk
        )
    except AlreadyEnqueued:
        audit.record("system", "enqueue_investigation", event.source_ip, "skipped",
                     reason="aynı IP için bekleyen görev var", event_id=event.pk)


def ingest_event(payload, replay=False):
    """Eşiği aşan bulgu için Event döner; eşik altındaysa None.

    replay=True: panelden oynatılan kayıtlı lab trafiği (bkz. core/replay.py). Olay aynı hattan
    geçer (incident, inceleme, öneri) ama işaretlidir: ayrı incident'e bağlanır, eylemleri hiçbir
    kademede gerçekten uygulanmaz (core/actions.py) ve tek tuşla silinebilir."""
    if not isinstance(payload, dict):
        raise IngestError("gövde JSON nesnesi olmalı")

    source_ip = str(payload.get("source_ip", "")).strip()
    try:
        ipaddress.ip_address(source_ip)
    except ValueError:
        raise IngestError("source_ip geçerli bir IP olmalı")

    risk = _score(payload, "risk_score", required=True)
    if risk < settings.RISK_LOW_THRESHOLD:
        return None

    features = payload.get("features") or {}
    if not isinstance(features, dict):
        raise IngestError("features nesne olmalı")

    with transaction.atomic():
        event = Event.objects.create(
            source_ip=source_ip,
            target_host=str(payload.get("target_host", ""))[:255],
            attack_type=str(payload.get("attack_type", "unknown"))[:64],
            xgb_label=str(payload.get("xgb_label", ""))[:64],
            xgb_score=_score(payload, "xgb_score"),
            ae_score=_score(payload, "ae_score"),
            lstm_score=_score(payload, "lstm_score"),
            risk_score=risk,
            risk_level=risk_level_for(risk),
            features=features,
            lstm_sequence=_lstm_sequence(payload),
            summary=str(payload.get("summary", ""))[:MAX_SUMMARY],
            is_replay=bool(replay),
        )
        audit.record("replay" if replay else "sensor", "ingest_event", event.source_ip, "created",
                     event_id=event.pk, risk_score=risk, risk_level=event.risk_level,
                     **({"replay": True} if replay else {}))
        incidents.attach_event(event)
        data = realtime.event_payload(event)
        transaction.on_commit(lambda: realtime.publish(realtime.CHANNEL_FEED, data))
        transaction.on_commit(lambda: enqueue_investigation(event))
    return event
