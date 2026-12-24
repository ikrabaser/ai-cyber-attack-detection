"""Saldırı tekrarı: kayıtlı bir lab trafiğini panelden, gerçek tespit hattından oynatır.

Kayıt (core/sample_logs/<id>/conn.log + ssh.log) sensörün AYNI kodundan geçer (sensor/ kütüphanesi:
zeek_reader -> features -> rules, isteğe bağlı XGBoost + Autoencoder + LSTM), çıkan her tespit
`ingest.ingest_event(payload, replay=True)` ile sanki sensör göndermiş gibi hatta girer: incident'e
bağlanır, incelemeye sıraya konur, ajan(lar) inceler, öneri yapılabilir. Panelde her şey canlı akar.

Gerçek trafikle karışmaması için (bkz. Event.is_replay):
- Tekrar olayları ayrı incident'e bağlanır (aynı IP için gerçek bir incident açık olsa bile).
- Eylemleri hiçbir kademede gerçekten uygulanmaz, enforce dahil (core/actions.py); e-posta gitmez.
- `clear()` tekrardan gelen olayları, incident'leri ve eylemleri tek seferde siler.

Panel komut çalıştırmaz: dosya okunur, sensör kodu bu süreç içinde import edilerek çağrılır.
Oynatma web sürecinde bir arka plan iş parçacığında koşar (işçi kuyruğunu meşgul etmesin, incelemeler
beklemesin diye); aynı anda tek tekrar koşabilir.
"""

import logging
import threading
import time
from datetime import timedelta
from pathlib import Path

from django.db import close_old_connections, connection, transaction
from django.utils import timezone
from django.utils.translation import gettext as _

from . import audit, ingest, log_analysis  # log_analysis sensör kütüphanesini sys.path'e ekler
from .models import Action, Event, Incident, ReplayRun

log = logging.getLogger(__name__)

SPEEDS = (1, 10, 30)
DEFAULT_SPEED = 10
# Kayıttaki iki tespit arası ne kadar uzun olursa olsun, oynatmada en fazla bu kadar beklenir.
MAX_GAP_SECONDS = 20.0
# Bu süre boyunca adım atmayan "oynatılıyor" kaydı yarıda kalmış sayılır (sunucu yeniden başladı vb.).
STALE_AFTER = timedelta(seconds=MAX_GAP_SECONDS + 40)

_lock = threading.Lock()
_stop_requested = set()


class ReplayError(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.message = message
        self.status = status


def _sensor():
    try:
        import features
        import rules
        import zeek_reader
        from client import build_event
    except ImportError as exc:
        raise ReplayError(_("Sensör kütüphanesi bulunamadı (sensor/ bu ortamda bağlanmamış olabilir, "
                            "bkz. docker-compose.yml)."), status=503) from exc
    return features, rules, zeek_reader, build_event


def _models(features_module):
    """Sensörün eğitilmiş modelleri (sensor/models). Bulunamayan model atlanır."""
    from autoencoder_model import AutoencoderModel
    from lstm_model import LstmModel
    from tree_model import TreeModel

    directory = Path(features_module.__file__).resolve().parent / "models"
    loaded = {}
    for key, cls, name in (("model", TreeModel, "xgb.json"), ("autoencoder", AutoencoderModel, "autoencoder.json"),
                           ("lstm", LstmModel, "lstm.json")):
        path = directory / name
        if path.exists():
            try:
                loaded[key] = cls.load(str(path))
            except (OSError, ValueError, KeyError):
                log.warning("Tekrar: %s yüklenemedi", path)
    return loaded


def _sample_dir(sample_id):
    if sample_id not in log_analysis.SAMPLES:
        raise ReplayError(_("Bilinmeyen kayıt."))
    return log_analysis.SAMPLE_DIR / sample_id


def detections(sample_id, use_models=True):
    """Kayıttan çıkan tespitler, zamana göre sıralı: [(Detection, payload), ...]."""
    features, rules, zeek_reader, build_event = _sensor()
    directory = _sample_dir(sample_id)
    ssh_path = directory / "ssh.log"
    ssh_records = list(zeek_reader.read_log(str(ssh_path))) if ssh_path.exists() else []
    rows = features.extract(zeek_reader.read_log(str(directory / "conn.log")),
                            window=features.WINDOW_SECONDS, ssh_records=ssh_records)
    kwargs = {}
    if use_models:
        loaded = _models(features)
        kwargs = {"model": loaded.get("model"), "model_threshold": rules.MODEL_MIN_PROB,
                  "autoencoder": loaded.get("autoencoder"), "lstm": loaded.get("lstm")}
    found = sorted(rules.detect(rows, window=features.WINDOW_SECONDS, **kwargs), key=lambda d: d.window_start)
    return [(det, build_event(det)) for det in found]


def _gaps(found, speed):
    """Her tespitten önce beklenecek süre (sn): kayıttaki aralık / hız, en fazla MAX_GAP_SECONDS."""
    gaps, previous = [], None
    for det, _payload in found:
        gap = 0.0 if previous is None else max(0.0, det.window_start - previous) / speed
        gaps.append(min(gap, MAX_GAP_SECONDS))
        previous = det.window_start
    return gaps


def preview(sample_id, use_models=True, speed=DEFAULT_SPEED):
    """Oynatmadan önce: kayıtta ne var, ne kadar sürer. Veritabanına yazmaz."""
    speed = _speed(speed)
    found = detections(sample_id, use_models)
    gaps = _gaps(found, speed)
    first = found[0][0].window_start if found else 0
    title, desc = log_analysis.SAMPLES[sample_id]
    return {
        "sample": {"id": sample_id, "title": str(title), "description": str(desc)},
        "speed": speed,
        "use_models": bool(use_models),
        "duration_seconds": round(sum(gaps), 1),
        "detections": [
            {
                "offset": round(det.window_start - first),
                "at": round(sum(gaps[: i + 1]), 1),
                "source_ip": det.src_ip,
                "target_host": payload.get("target_host") or "",
                "attack_type": det.attack_type,
                "risk_level": det.level,
                "risk_score": round(det.risk_score, 4),
                "detected_by": det.detected_by,
            }
            for i, (det, payload) in enumerate(found)
        ],
    }


def _speed(value):
    try:
        value = int(value)
    except (TypeError, ValueError):
        raise ReplayError(_("Geçersiz hız."))
    if value not in SPEEDS:
        raise ReplayError(_("Geçersiz hız."))
    return value


def _mark_stale():
    cutoff = timezone.now() - STALE_AFTER
    for run in ReplayRun.objects.filter(status=ReplayRun.Status.RUNNING):
        if (run.heartbeat or run.created_at) < cutoff:
            run.status = ReplayRun.Status.INTERRUPTED
            run.finished_at = timezone.now()
            run.save(update_fields=["status", "finished_at"])


def _spawn(target, *args):
    threading.Thread(target=target, args=args, name="attack-replay", daemon=True).start()


def start(user, sample_id, speed=DEFAULT_SPEED, use_models=True):
    speed = _speed(speed)
    _sample_dir(sample_id)
    with _lock:
        _mark_stale()
        if ReplayRun.objects.filter(status=ReplayRun.Status.RUNNING).exists():
            raise ReplayError(_("Bir tekrar zaten oynatılıyor."), status=409)
        found = detections(sample_id, use_models)
        if not found:
            raise ReplayError(_("Bu kayıtta tespit çıkmadı, oynatılacak bir şey yok."))
        run = ReplayRun.objects.create(
            started_by=f"user:{user.pk}", sample=sample_id, speed=speed, use_models=bool(use_models),
            total=len(found), heartbeat=timezone.now(),
        )
    audit.record(f"user:{user.pk}", "replay_started", sample_id, "ok", replay_id=run.pk, speed=speed,
                 use_models=bool(use_models), detections=len(found))
    _spawn(_play, run.pk, found)
    return run


def _play(run_id, found, sleep=time.sleep):
    """Arka planda: tespitleri sırayla, kayıttaki aralıklarla (hıza bölünmüş) hatta sokar."""
    in_thread = threading.current_thread() is not threading.main_thread()
    if in_thread:
        close_old_connections()
    try:
        run = ReplayRun.objects.get(pk=run_id)
        for gap, (_det, payload) in zip(_gaps(found, run.speed), found):
            waited = 0.0
            while waited < gap:  # durdurma isteğine çabuk cevap vermek için küçük adımlarla bekle
                if run_id in _stop_requested:
                    break
                step = min(0.25, gap - waited)
                sleep(step)
                waited += step
            if run_id in _stop_requested:
                break
            event = ingest.ingest_event(payload, replay=True)
            run.sent += 1
            if event is not None:
                run.event_ids = [*run.event_ids, event.pk]
            run.heartbeat = timezone.now()
            run.save(update_fields=["sent", "event_ids", "heartbeat"])
        stopped = run_id in _stop_requested
        run.status = ReplayRun.Status.STOPPED if stopped else ReplayRun.Status.DONE
        run.finished_at = timezone.now()
        run.save(update_fields=["status", "finished_at"])
        audit.record(run.started_by or "system", "replay_finished", run.sample, run.status, replay_id=run.pk,
                     sent=run.sent, total=run.total)
    except Exception as exc:  # noqa: BLE001 - arka plan iş parçacığı sessizce ölmesin
        log.exception("Saldırı tekrarı başarısız: #%s", run_id)
        ReplayRun.objects.filter(pk=run_id).update(status=ReplayRun.Status.FAILED, finished_at=timezone.now(),
                                                   error=type(exc).__name__[:200])
    finally:
        _stop_requested.discard(run_id)
        if in_thread:  # iş parçacığının kendi veritabanı bağlantısı açık kalmasın
            connection.close()


def stop(user):
    run = ReplayRun.objects.filter(status=ReplayRun.Status.RUNNING).first()
    if run is None:
        raise ReplayError(_("Oynatılan bir tekrar yok."), status=409)
    _stop_requested.add(run.pk)
    audit.record(f"user:{user.pk}", "replay_stop_requested", run.sample, "ok", replay_id=run.pk)
    return run


def counts():
    replay_events = Event.objects.filter(is_replay=True)
    return {
        "events": replay_events.count(),
        "incidents": Incident.objects.filter(is_replay=True).count(),
        "actions": Action.objects.filter(event__is_replay=True).count(),
    }


def clear(user):
    """Tekrardan gelen olayları, incident'leri ve bu olaylara bağlı eylemleri siler. Gerçek kayıtlara
    dokunmaz; denetim kaydı silinmez (ne oynatıldığı ve silindiği orada kalır)."""
    if ReplayRun.objects.filter(status=ReplayRun.Status.RUNNING).exists():
        raise ReplayError(_("Önce oynatılan tekrarı durdur."), status=409)
    with transaction.atomic():
        removed = counts()
        Action.objects.filter(event__is_replay=True).delete()
        incident_ids = list(Incident.objects.filter(is_replay=True).values_list("pk", flat=True))
        Event.objects.filter(is_replay=True).delete()
        Incident.objects.filter(pk__in=incident_ids).delete()
        ReplayRun.objects.exclude(status=ReplayRun.Status.RUNNING).update(event_ids=[])
        audit.record(f"user:{user.pk}", "replay_cleared", "", "ok", **removed)
    return removed


def _run_dict(run):
    if run is None:
        return None
    title, _desc = log_analysis.SAMPLES.get(run.sample, (run.sample, ""))
    last_event = Event.objects.filter(pk__in=run.event_ids).order_by("-pk").first() if run.event_ids else None
    return {
        "id": run.pk,
        "sample": run.sample,
        "sample_title": str(title),
        "speed": run.speed,
        "use_models": run.use_models,
        "status": run.status,
        "total": run.total,
        "sent": run.sent,
        "created_at": run.created_at.isoformat(),
        "finished_at": run.finished_at.isoformat() if run.finished_at else None,
        "incident_id": last_event.incident_id if last_event else None,
    }


def state():
    _mark_stale()
    return {
        "samples": log_analysis.sample_list(),
        "speeds": list(SPEEDS),
        "default_speed": DEFAULT_SPEED,
        "run": _run_dict(ReplayRun.objects.first()),
        "counts": counts(),
    }
