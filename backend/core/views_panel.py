"""Canlı panel: tek sayfa + başlangıç verisi (snapshot) uç noktası.

Panel yalnızca `is_staff` kullanıcılara açıktır. Sayfa yüklenince snapshot ile
son olaylar/eylemler alınır; sonrası Centrifugo üzerinden canlı akar. Onay, red
ve geri alma butonları Centrifugo RPC'sini (`ids:*`) kullanır, yani karar yine
doğrulanmış staff oturumundan ve politika katmanından (core.actions) geçer.

Güvenlik: olay alanları (özet, saldırı türü, hedef...) saldırgan kontrolünde
olabilir. Şablon bunları yalnızca `textContent` ile basar; ayrıca sıkı bir CSP
(nonce'lu script/style, dış bağlantı yalnızca Centrifugo) gönderilir.
"""

import json
import logging
import secrets
from functools import lru_cache, wraps
from pathlib import Path
from urllib.parse import urlsplit

from django.conf import settings
from django.contrib.admin.views.decorators import staff_member_required
from django.core.exceptions import ImproperlyConfigured
from django.http import Http404, HttpResponse, JsonResponse, StreamingHttpResponse
from django.shortcuts import render
from django.views.decorators.http import require_GET, require_POST

from . import audit, copilot, event_filters, incident_detail, realtime, source_detail, stats, whatif
from .models import Action, AuditLog, Device, Event, FirewallRule, Incident

log = logging.getLogger(__name__)

SNAPSHOT_EVENTS = 50
SNAPSHOT_ACTIONS = 100
SNAPSHOT_STEPS = 40
SNAPSHOT_INCIDENTS = 50

# İstemci kütüphanesi dış CDN'den değil, depodaki dosyadan (core/vendor/) sunulur: panel internetsiz
# de çalışır, CSP'de dış script kaynağı gerekmez. Dosya npm paketinin `dist/centrifuge.js`'idir;
# SRI hash'i bozulmaya karşı tarayıcıda da kontrol edilir (testler hash'i dosyayla karşılaştırır).
CENTRIFUGE_VERSION = "5.7.4"
CENTRIFUGE_FILE = Path(__file__).resolve().parent / "vendor" / f"centrifuge-{CENTRIFUGE_VERSION}.js"
CENTRIFUGE_URL = f"/panel/vendor/centrifuge-{CENTRIFUGE_VERSION}.js"
CENTRIFUGE_SRI = "sha384-Iz2tPn0Bdkrz7y4HN3TY1XBlxpW+TjRqSbTJc2ENckVFOGn9tDUNezcC3CF5pO+h"

# Grafikler için Chart.js, aynı yöntemle (npm paketinin `dist/chart.umd.js`'i, MIT lisanslı).
CHART_VERSION = "4.6.1"
CHART_FILE = Path(__file__).resolve().parent / "vendor" / f"chart-{CHART_VERSION}.umd.js"
CHART_URL = f"/panel/vendor/chart-{CHART_VERSION}.umd.js"
CHART_SRI = "sha384-lm7tNiW/3uF4tLujoEeoR94zIODe3hCWqRtW0UgxpQE3QslzOhlD22UqQk1tSBhB"

MODE_LABELS = {
    "advise": "Öneri modu: hiçbir şey otomatik yapılmaz",
    "dry_run": "Kuru çalıştırma: otomatik eylemler uygulanmaz, kaydedilir",
    "enforce": "Uygulama: düşük riskli eylemler otomatik uygulanır",
}


def _staff_json(view):
    """Oturum yoksa yönlendirme yerine JSON 403 döner (fetch için)."""

    @wraps(view)
    def wrapper(request, *args, **kwargs):
        user = request.user
        if not (user.is_authenticated and user.is_active and user.is_staff):
            return JsonResponse({"error": "yetkisiz"}, status=403)
        return view(request, *args, **kwargs)

    return wrapper


def _ws_url(request):
    """Tarayıcının Centrifugo'ya bağlanacağı adres.

    Çerez ana makine adına bağlıdır (port'a değil). Sayfa `127.0.0.1` ile açıldıysa
    WebSocket de `127.0.0.1`'e gitmeli ki oturum çerezi connect proxy'ye ulaşsın;
    bu yüzden ana makine adı istekten türetilir.
    """
    configured = getattr(settings, "RT_WS_URL", "")
    if configured:
        return configured
    host = urlsplit(f"//{request.get_host()}").hostname or "localhost"
    if ":" in host:  # IPv6
        host = f"[{host}]"
    scheme = "wss" if request.is_secure() else "ws"
    return f"{scheme}://{host}:{settings.RT_PUBLIC_PORT}/connection/websocket"


def _csp(nonce, ws_url):
    parts = urlsplit(ws_url)
    ws_origin = f"{parts.scheme}://{parts.netloc}"
    return "; ".join(
        [
            "default-src 'none'",
            f"script-src 'nonce-{nonce}'",
            f"style-src 'nonce-{nonce}'",
            f"connect-src 'self' {ws_origin}",
            "img-src data:",  # boş favicon (data:,) için
            "base-uri 'none'",
            "form-action 'none'",
            "frame-ancestors 'none'",
        ]
    )


@lru_cache(maxsize=4)
def _vendor_bytes(path):
    return path.read_bytes()


def _serve_vendor(path, name):
    """Vendored kütüphane dosyası. Herkese açık bir kütüphane kodudur; panel verisi içermez."""
    try:
        body = _vendor_bytes(path)
    except OSError:
        raise Http404(f"{name} dosyası bulunamadı")
    response = HttpResponse(body, content_type="text/javascript; charset=utf-8")
    response["Cache-Control"] = "public, max-age=86400"
    return response


@require_GET
def centrifuge_js(request):
    return _serve_vendor(CENTRIFUGE_FILE, "centrifuge-js")


@require_GET
def chart_js(request):
    return _serve_vendor(CHART_FILE, "chart.js")


@require_GET
@staff_member_required
def panel(request):
    nonce = secrets.token_urlsafe(16)
    ws_url = _ws_url(request)
    mode = settings.AUTO_REMEDIATION_MODE
    context = {
        "csp_nonce": nonce,
        "centrifuge_src": CENTRIFUGE_URL,
        "centrifuge_sri": CENTRIFUGE_SRI,
        "chart_src": CHART_URL,
        "chart_sri": CHART_SRI,
        "mode": mode,
        "mode_label": MODE_LABELS.get(mode, mode),
        "username": request.user.get_username(),
        "config": {
            "wsUrl": ws_url,
            "snapshotUrl": "/panel/api/snapshot/",
            "statsUrl": "/panel/api/stats/",
            "eventsUrl": "/panel/api/events/",
            "sourceUrl": "/panel/api/source/",
            "incidentUrl": "/panel/api/incident/",
            "mlUrl": "/panel/api/ml/",
            "copilotUrl": "/panel/api/copilot/",
            "topologyUrl": "/panel/api/topology/",
            "whatifUrl": "/panel/api/whatif/",
            "mode": mode,
            "cyberguardResponseAllowed": copilot.user_can_use_response_mode(request.user),
            "channels": [
                realtime.CHANNEL_FEED,
                realtime.CHANNEL_ACTIONS,
                realtime.CHANNEL_PIPELINE,
                realtime.CHANNEL_INCIDENTS,
            ],
        },
    }
    response = render(request, "core/panel.html", context)
    response["Content-Security-Policy"] = _csp(nonce, ws_url)
    response["Cache-Control"] = "no-store"
    return response


@require_GET
@_staff_json
def snapshot(request):
    events = Event.objects.order_by("-id")[:SNAPSHOT_EVENTS]
    actions = Action.objects.select_related("event").order_by("-id")[:SNAPSHOT_ACTIONS]
    steps = AuditLog.objects.order_by("-id")[:SNAPSHOT_STEPS]
    incident_rows = Incident.objects.order_by("-last_seen", "-id")[:SNAPSHOT_INCIDENTS]
    response = JsonResponse(
        {
            "events": [realtime.event_payload(e) for e in events],
            "actions": [realtime.action_payload(a) for a in actions],
            "steps": [realtime.pipeline_payload(s) for s in steps],
            "incidents": [realtime.incident_payload(i) for i in incident_rows],
        }
    )
    response["Cache-Control"] = "no-store"
    return response


@require_GET
@_staff_json
def stats_view(request):
    """Grafikler için özet sayılar. Yalnızca sayı ve kısa etiket döner; özet/özellik alanları yok."""
    range_key = request.GET.get("range", stats.DEFAULT_RANGE)
    if range_key not in stats.RANGES:
        return JsonResponse({"error": "geçersiz aralık"}, status=400)
    response = JsonResponse(stats.build_stats(range_key))
    response["Cache-Control"] = "no-store"
    return response


ML_REPORT_PATH = Path(__file__).resolve().parent / "ml_report.json"


@lru_cache(maxsize=1)
def _ml_report():
    """ml/export_report.py'nin yazdığı çevrimdışı değerlendirme; dosya sabit olduğundan bir kez okunur."""
    try:
        return json.loads(ML_REPORT_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


@require_GET
@_staff_json
def ml_report_view(request):
    """Model değerlendirmesi sekmesi için hazır sayılar (canlı veri değil, veri kümesi sonucu)."""
    report = _ml_report()
    if report is None:
        return JsonResponse({"error": "model raporu yok"}, status=404)
    response = JsonResponse(report)
    response["Cache-Control"] = "no-store"
    return response


@require_GET
@_staff_json
def events_view(request):
    """Filtrelenmiş olay listesi (en yeni önce). Alanlar canlı akıştakiyle aynı biçimdedir."""
    try:
        filters = event_filters.parse(request.GET)
    except event_filters.FilterError as exc:
        return JsonResponse({"error": str(exc)}, status=400)
    matching = event_filters.apply(Event.objects.all(), filters)
    items = matching.order_by("-id")[: event_filters.LIMIT]
    response = JsonResponse(
        {
            "events": [realtime.event_payload(e) for e in items],
            "total": matching.count(),
            "limit": event_filters.LIMIT,
        }
    )
    response["Cache-Control"] = "no-store"
    return response


@require_GET
@_staff_json
def source_view(request):
    """Bir kaynak IP'nin zaman çizelgesi: özet, olaylar (eskiden yeniye), eşikler, ilgili eylemler."""
    try:
        data = source_detail.build_source(request.GET.get("ip"))
    except source_detail.SourceError as exc:
        return JsonResponse({"error": str(exc)}, status=400)
    response = JsonResponse(data)
    response["Cache-Control"] = "no-store"
    return response


@require_GET
@_staff_json
def incident_view(request):
    """Tek incident: olaylar, ajan çalışmaları ve eylemler. Ham `features` dönmez."""
    try:
        data = incident_detail.build_incident(request.GET.get("id"))
    except incident_detail.IncidentError as exc:
        return JsonResponse({"error": str(exc)}, status=400)
    except incident_detail.IncidentNotFound as exc:
        return JsonResponse({"error": str(exc)}, status=404)
    response = JsonResponse(data)
    response["Cache-Control"] = "no-store"
    return response


@require_GET
@_staff_json
def topology_view(request):
    """Senaryo Analizi panelinin dropdown'ları için: bilinen cihazlar ve firewall kuralları (bkz.
    core/models.py: Device, FirewallRule — elle girilir, admin'den düzenlenir). Salt okunur envanter
    listesi; CyberGuard sohbetindeki simulate_what_if_*/assess_what_if_* araçlarıyla AYNI veriye
    bakar (bkz. core/whatif.py)."""
    devices = [
        {"id": d.pk, "name": d.name, "ip": d.ip_address, "criticality": d.criticality, "role": d.role}
        for d in Device.objects.order_by("name")
    ]
    rules = [
        {
            "id": r.pk, "name": r.name, "source": r.source, "destination": r.destination,
            "port": r.port, "protocol": r.protocol, "action": r.action, "enabled": r.enabled,
        }
        for r in FirewallRule.objects.order_by("priority", "id")
    ]
    response = JsonResponse({"devices": devices, "firewall_rules": rules})
    response["Cache-Control"] = "no-store"
    return response


# Senaryo adı -> core.whatif fonksiyonuna yönlendirme. Panelin yapılandırılmış formundan VE
# CyberGuard sohbetindeki simulate_what_if_*/assess_what_if_* araçlarından AYNI motor çağrılır —
# iki yüzey de tutarlı sonuç verir (bkz. copilot.py:_run_readonly_tool).
WHAT_IF_SCENARIOS = {
    "close_port": lambda p: whatif.close_port(p.get("device"), p.get("port"), p.get("protocol", "tcp")),
    "isolate_host": lambda p: whatif.isolate_host(p.get("device")),
    "firewall_rule_change": lambda p: whatif.change_firewall_rule(
        p.get("rule_id"), new_action=p.get("new_action"), disable=p.get("disable", False)
    ),
    "vulnerability_risk": lambda p: whatif.vulnerability_risk(p.get("cve_id"), p.get("device")),
    "false_positive_safety": lambda p: whatif.false_positive_safety(p.get("event_id")),
}


@require_POST
@_staff_json
def whatif_view(request):
    """Senaryo Analizi: yapılandırılmış girdiyle (host/port/kural seç) bir What-If senaryosunu
    SİSTEMDE HİÇBİR ŞEY DEĞİŞTİRMEDEN, anında ve LLM'siz hesaplar (bkz. core/whatif.py). Sonucu
    isterse kullanıcı ayrıca CyberGuard sohbetine de taşıyıp yorumlatabilir (panel.html)."""
    try:
        payload = json.loads(request.body or b"{}")
    except json.JSONDecodeError:
        return JsonResponse({"error": "geçersiz istek gövdesi"}, status=400)

    scenario = payload.get("scenario")
    handler = WHAT_IF_SCENARIOS.get(scenario)
    if handler is None:
        return JsonResponse({"error": f"geçersiz senaryo: {scenario}"}, status=400)

    result = handler(payload)
    status = 400 if "error" in result else 200
    if status == 200:
        audit.record(
            f"user:{request.user.pk}", "whatif_analysis", scenario, "ok",
            **{k: v for k, v in payload.items() if k != "scenario"},
        )
    response = JsonResponse(result, status=status)
    response["Cache-Control"] = "no-store"
    return response


COPILOT_MAX_MESSAGE_CHARS = 2000
COPILOT_MAX_TURNS = 20  # kaç önceki (kullanıcı+asistan) tur kabul edilir; fazlası yok sayılır


def _clean_copilot_history(raw):
    """İstemcinin gönderdiği önceki turları doğrular; geçersiz/aşırı uzun girdiyi sessizce atar
    (istemcinin kendi sohbet geçmişi, saldırgan kontrolünde değil ama yine de dış girdi)."""
    if not isinstance(raw, list):
        return []
    cleaned = []
    for item in raw[-COPILOT_MAX_TURNS * 2:]:
        if not isinstance(item, dict):
            continue
        role = item.get("role")
        content = str(item.get("content", ""))[:COPILOT_MAX_MESSAGE_CHARS]
        if role in ("user", "assistant") and content:
            cleaned.append({"role": role, "content": content})
    return cleaned


def _sse_event(data):
    return f"data: {json.dumps(data, ensure_ascii=False, default=str)}\n\n"


@require_POST
@_staff_json
def copilot_view(request):
    """CyberGuard sohbeti: panel verisini sorgulayan çok turlu bir sohbet. Üç mod destekler (bkz.
    copilot.Mode); Müdahale modu yalnızca `core.use_cyberguard_response` iznine sahip kullanıcılar
    içindir — izin burada (istek seviyesinde) VE copilot.CopilotAgent.reply_stream içinde (defense
    in depth) ayrı ayrı doğrulanır. CSRF korumalıdır (bkz. panel.html'de {% csrf_token %} ve istek
    başlığındaki X-CSRFToken).

    Yanıt, model metni parça parça üretirken aynı anda akar (SSE, `text/event-stream`) —
    kullanıcı tüm yanıt bitene kadar beklemek zorunda kalmaz. Yalnızca İSTEK doğrulaması (boş/çok
    uzun mesaj, geçersiz mod, yetkisiz Müdahale denemesi) normal bir JSON hata yanıtıyla (400/403)
    sonuçlanır — bunlar akış başlamadan önce kontrol edilir. Akış başladıktan sonra oluşan bir hata
    (ör. Anthropic API çöktü) artık HTTP durum koduyla değil, akış içindeki bir
    {"type": "error", ...} olayıyla bildirilir; o noktada başlıklar (200 OK) zaten gönderilmiştir."""
    try:
        payload = json.loads(request.body or b"{}")
    except json.JSONDecodeError:
        return JsonResponse({"error": "geçersiz istek gövdesi"}, status=400)

    message = str(payload.get("message", "")).strip()
    if not message:
        return JsonResponse({"error": "mesaj boş olamaz"}, status=400)
    if len(message) > COPILOT_MAX_MESSAGE_CHARS:
        return JsonResponse(
            {"error": f"mesaj en fazla {COPILOT_MAX_MESSAGE_CHARS} karakter olabilir"}, status=400
        )
    history = _clean_copilot_history(payload.get("history"))

    mode = str(payload.get("mode", copilot.DEFAULT_MODE))
    if mode not in copilot.VALID_MODES:
        return JsonResponse({"error": f"geçersiz mod: {mode}"}, status=400)
    if mode == copilot.Mode.RESPONSE and not copilot.user_can_use_response_mode(request.user):
        audit.record(f"user:{request.user.pk}", "cyberguard_response_mode_denied", "",
                     "refused", requested_mode=mode)
        return JsonResponse({"error": "Müdahale modunu kullanma yetkin yok"}, status=403)

    try:
        agent = copilot.get_copilot()
    except ImproperlyConfigured as exc:
        return JsonResponse({"error": str(exc)}, status=503)

    user = request.user

    def _stream():
        tool_names = []
        try:
            for event in agent.reply_stream(history, message, mode=mode, user=user):
                if event.get("type") == "tool_call":
                    tool_names.append(event.get("name"))
                yield _sse_event(event)
            audit.record(f"user:{user.pk}", "cyberguard_chat", "", "ok",
                         mode=mode, tool_calls=tool_names)
        except Exception:  # noqa: BLE001 - Anthropic API hatası akışı çökertmemeli
            log.exception("CyberGuard yanıt üretemedi")
            yield _sse_event({
                "type": "error",
                "error": "asistan şu anda yanıt veremedi, az sonra tekrar dene",
            })

    response = StreamingHttpResponse(_stream(), content_type="text/event-stream")
    response["Cache-Control"] = "no-store"
    response["X-Accel-Buffering"] = "no"  # ileride bir nginx/proxy eklenirse arabelleklemeyi kapatır
    return response
