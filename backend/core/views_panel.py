"""Canlı panel: tek sayfa + başlangıç verisi (snapshot) uç noktası.

Panel, `core.view_workspace` iznine sahip kullanıcılara açıktır (rol tabanlı: bkz. core/rbac.py).
Okuma uç noktaları bu izni, yazma uç noktaları (envanter, senaryo kaydı) ayrıca kendi iznini ister.
Sayfa yüklenince snapshot ile son olaylar/eylemler alınır; sonrası Centrifugo üzerinden canlı akar.
Onay, red ve geri alma butonları Centrifugo RPC'sini (`ids:*`) kullanır, yani karar yine doğrulanmış
oturumdan, rol iznine ve politika katmanına (core.actions) göre verilir.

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
from django.contrib.auth.views import redirect_to_login
from django.core.exceptions import ImproperlyConfigured
from django.http import Http404, HttpResponse, JsonResponse, StreamingHttpResponse
from django.shortcuts import render
from django.utils import translation
from django.utils.translation import gettext
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from . import agent_tools, assets, attck, audit, copilot, copilot_conversations, event_filters, incident_detail, log_analysis, realtime, scenario_runs, source_detail, stats, topology, whatif
from . import ai_overview, llm, login_throttle, rbac, remediation_mode, replay, site_pages
from . import incident_notes
from . import incident_printout as incident_printout_data
from .models import (
    Action, AuditLog, CopilotConversation, Dependency, Device, DeviceService, Event, FirewallRule,
    Incident, ScenarioRun,
)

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


def _perm_json(perm, write_perm=None):
    """İzin yoksa yönlendirme yerine JSON 403 döner (fetch için).

    `write_perm` verilirse GET/HEAD dışındaki yöntemler (POST/PATCH/DELETE) bu izni de ister; böylece
    aynı uç noktada listeleme herkese, değiştirme yalnızca yetkili role açık kalır. Yetkisiz yazma
    denemeleri denetim kaydına düşer.
    """

    def decorator(view):
        @wraps(view)
        def wrapper(request, *args, **kwargs):
            user = request.user
            if not rbac.can(user, perm):
                return JsonResponse({"error": "yetkisiz"}, status=403)
            if write_perm and request.method not in ("GET", "HEAD") and not rbac.can(user, write_perm):
                audit.record(f"user:{user.pk}", "permission_denied", request.path, "denied",
                             method=request.method, permission=write_perm)
                return JsonResponse({"error": "bu işlem için rolünüzün yetkisi yok"}, status=403)
            return view(request, *args, **kwargs)

        return wrapper

    return decorator


_view_json = _perm_json(rbac.VIEW_WORKSPACE)
_inventory_json = _perm_json(rbac.VIEW_WORKSPACE, write_perm=rbac.MANAGE_INVENTORY)
_scenario_json = _perm_json(rbac.VIEW_WORKSPACE, write_perm=rbac.SAVE_SCENARIOS)
# Saldırı tekrarı: durumu ve önizlemeyi panel rolü görür; oynatmak, durdurmak ve silmek eylem kararı
# verebilen role (Müdahale sorumlusu, Yönetici) açıktır, çünkü tekrar müdahale hattını tetikler.
_replay_json = _perm_json(rbac.VIEW_WORKSPACE, write_perm=rbac.DECIDE_ACTION)
_mode_json = _perm_json(rbac.VIEW_WORKSPACE, write_perm=rbac.CHANGE_REMEDIATION_MODE)
# Incident notu: okumak panel rolüne, yazmak incident kararı verebilen role açık (bkz. core/incident_notes.py).
_notes_json = _perm_json(rbac.VIEW_WORKSPACE, write_perm=rbac.TRIAGE_INCIDENT)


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
            "img-src 'self' data:",  # favicon /site/ altından (bkz. views_website.SITE_ASSETS)
            "base-uri 'none'",
            # 'none' değil 'self': panelin kendi TR/EN dil formu (core/templates/core/panel.html,
            # action="{% url 'set_language' %}") aynı origin'e POST atar — 'none' bunu da engeller.
            "form-action 'self'",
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
def panel(request):
    user = request.user
    if not user.is_authenticated:
        return redirect_to_login(request.get_full_path(), "workspace-login")
    if not rbac.can(user, rbac.VIEW_WORKSPACE):
        # Giriş yapmış ama panel rolü yok (ör. yalnızca /admin/ hesabı): bilgi sızdırmayan kısa yanıt.
        return HttpResponse("Bu hesaba bir panel rolü atanmamış. Yöneticinize başvurun.",
                            status=403, content_type="text/plain; charset=utf-8")
    nonce = secrets.token_urlsafe(16)
    ws_url = _ws_url(request)
    mode = remediation_mode.current()
    context = {
        "csp_nonce": nonce,
        "centrifuge_src": CENTRIFUGE_URL,
        "centrifuge_sri": CENTRIFUGE_SRI,
        "chart_src": CHART_URL,
        "chart_sri": CHART_SRI,
        "mode": mode,
        "mode_label": MODE_LABELS.get(mode, mode),
        "max_auto_block_minutes": settings.MAX_AUTO_BLOCK_TTL_SECONDS // 60,
        "username": request.user.get_username(),
        "role_label": rbac.role_label(request.user),
        "show_admin_link": request.user.is_staff,
        "config": {
            "wsUrl": ws_url,
            "snapshotUrl": "/panel/api/snapshot/",
            "remediationModeUrl": "/panel/api/remediation-mode/",
            "statsUrl": "/panel/api/stats/",
            "eventsUrl": "/panel/api/events/",
            "sourceUrl": "/panel/api/source/",
            "incidentUrl": "/panel/api/incident/",
            "explainUrl": "/panel/api/explain/",
            "mlUrl": "/panel/api/ml/",
            "assetsUrl": "/panel/api/assets/",
            "attckMatrixUrl": "/panel/api/attck-matrix/",
            "logAnalyzerUrl": "/panel/api/log-analyzer/",
            "aiOverviewUrl": "/panel/api/ai/",
            "aiShiftUrl": "/panel/api/ai/shift/",
            "incidentNotesUrl": "/panel/api/incident/notes/",
            "replayUrl": "/panel/api/replay/",
            # Olayları bir yapay zekâ ajanı mı inceliyor (menüdeki CyberFocus AI işaretinin canlı noktası için).
            "aiInvestigates": ai_overview.BACKENDS.get(settings.AGENT_BACKEND) in ("team", "single"),
            "logSamples": log_analysis.sample_list(),
            "copilotUrl": "/panel/api/copilot/",
            "copilotConversationsUrl": "/panel/api/copilot/conversations/",
            "topologyUrl": "/panel/api/topology/",
            "whatifUrl": "/panel/api/whatif/",
            "whatifStatsUrl": "/panel/api/whatif/stats/",
            "whatifSaveUrl": "/panel/api/whatif/save/",
            "whatifHistoryUrl": "/panel/api/whatif/history/",
            "topologyGraphUrl": "/panel/api/topology/graph/",
            "devicesUrl": "/panel/api/topology/devices/",
            "dependenciesUrl": "/panel/api/topology/dependencies/",
            "firewallRulesUrl": "/panel/api/topology/firewall-rules/",
            "mode": mode,
            "cyberguardResponseAllowed": copilot.user_can_use_response_mode(request.user),
            "llmProviders": llm.available_providers(),
            "llmModels": llm.provider_models(),
            # Yalnızca yetkisiz düğmeleri gizlemek için; asıl denetim sunucuda (bkz. core/rbac.py).
            "can": rbac.capabilities(request.user),
            "channels": [
                realtime.CHANNEL_FEED,
                realtime.CHANNEL_ACTIONS,
                realtime.CHANNEL_PIPELINE,
                realtime.CHANNEL_INCIDENTS,
            ],
        },
        # Favicon adreslerindeki ?v= (bkz. site_pages.asset_version): logo değişince eskisi önbellekte kalmasın.
        "asset_v": site_pages.asset_version(),
    }
    response = render(request, "core/panel.html", context)
    response["Content-Security-Policy"] = _csp(nonce, ws_url)
    response["Cache-Control"] = "no-store"
    return response


@require_GET
def incident_printout(request, incident_id):
    """Incident raporunun yazdırılabilir sayfası (bkz. core/incident_printout.py). ?print=1 ile açılınca
    tarayıcının yazdırma penceresi kendiliğinden gelir; "PDF olarak kaydet" oradan seçilir."""
    user = request.user
    if not user.is_authenticated:
        return redirect_to_login(request.get_full_path(), "workspace-login")
    if not rbac.can(user, rbac.VIEW_WORKSPACE):
        return HttpResponse("Bu hesaba bir panel rolü atanmamış. Yöneticinize başvurun.",
                            status=403, content_type="text/plain; charset=utf-8")
    try:
        report = incident_printout_data.build_report(str(incident_id), user)
    except incident_detail.IncidentNotFound:
        return HttpResponse(gettext("incident bulunamadı"), status=404, content_type="text/plain; charset=utf-8")
    nonce = secrets.token_urlsafe(16)
    response = render(request, "core/incident_printout.html",
                      {"r": report, "csp_nonce": nonce, "asset_v": site_pages.asset_version()})
    response["Content-Security-Policy"] = _csp(nonce, _ws_url(request))
    response["Cache-Control"] = "no-store"
    audit.record(f"user:{user.pk}", "incident_report_viewed", report["incident"]["source_ip"], "ok",
                 incident_id=report["incident"]["id"])
    return response


@require_GET
@_view_json
def snapshot(request):
    events = Event.objects.order_by("-id")[:SNAPSHOT_EVENTS]
    actions = Action.objects.select_related("event").order_by("-id")[:SNAPSHOT_ACTIONS]
    steps = AuditLog.objects.filter(verb__regex=realtime.PIPELINE_VERB_REGEX).order_by("-id")[:SNAPSHOT_STEPS]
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
@_view_json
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
@_view_json
def assets_view(request):
    """Varlık Yönetimi sekmesi: özet KPI'ları (core/assets.py:asset_inventory_summary) ve
    kritiklik/işletim sistemi/açık bulgu etiketli cihaz listesi (device_rows). Salt okunur —
    cihaz/bulgu düzenlemesi admin'den yapılır (bkz. FindingAdmin, DeviceAdmin)."""
    response = JsonResponse({"summary": assets.asset_inventory_summary(), "devices": assets.device_rows()})
    response["Cache-Control"] = "no-store"
    return response


@require_GET
@_view_json
def attck_matrix_view(request):
    """MITRE ATT&CK Matrisi sekmesi: core/attck.py:coverage_matrix. Sensörün TANIDIĞI tekniklerin
    (şu an yalnızca 2) tüm zamanlardaki gerçek tetiklenme durumu — MITRE'nin tüm enterprise
    matrisine göre değil, yalnızca bu bilinen teknik sayısına göre bir kapsama oranı (bkz. o
    fonksiyonun docstring'i)."""
    response = JsonResponse(attck.coverage_matrix())
    response["Cache-Control"] = "no-store"
    return response


@require_POST
@_view_json
def log_analyzer_view(request):
    """Zeek Log Analizi sekmesi: yüklenen bir conn.log'u (+ isteğe bağlı ssh.log) sensörün
    CANLI kullandığı aynı kural mantığıyla analiz eder (bkz. core/log_analysis.py). SALT-OKUNUR:
    hiçbir Incident/Event yazmaz, yalnızca "bu trafik canlıda ne tetiklerdi" raporu döner."""
    sample = request.POST.get("sample")
    try:
        if sample:
            # Laboratuvarda koşturulmuş saldırıların kayıtları (bkz. log_analysis.SAMPLES); yükleme gerekmez.
            result = log_analysis.analyze_sample(sample)
        else:
            result = log_analysis.analyze(
                request.FILES.get("conn_log"), request.FILES.get("ssh_log"),
            )
    except log_analysis.LogAnalysisError as exc:
        return JsonResponse({"error": str(exc)}, status=400)
    audit.record(f"user:{request.user.pk}", "log_analysis", sample or "upload", "ok",
                 windows_examined=result["windows_examined"], detections=len(result["detections"]))
    response = JsonResponse(result)
    response["Cache-Control"] = "no-store"
    return response


@require_GET
@_view_json
def ai_shift_view(request):
    """CyberFocus AI vardiya özeti (bkz. ai_overview.shift_summary)."""
    response = JsonResponse(ai_overview.shift_summary())
    response["Cache-Control"] = "no-store"
    return response


@require_GET
@_view_json
def ai_overview_view(request):
    """Yapay zekâ sekmesi: yapılandırma, ekip istatistikleri, son ekip koşuları, model kullanımı
    (bkz. core/ai_overview.py). ?hours=24 ya da 168."""
    try:
        hours = int(request.GET.get("hours", 24))
    except ValueError:
        hours = 24
    response = JsonResponse(ai_overview.overview(hours))
    response["Cache-Control"] = "no-store"
    return response


@require_GET
@_view_json
def ml_report_view(request):
    """Model değerlendirmesi sekmesi için hazır sayılar (canlı veri değil, veri kümesi sonucu)."""
    report = _ml_report()
    if report is None:
        return JsonResponse({"error": "model raporu yok"}, status=404)
    response = JsonResponse(report)
    response["Cache-Control"] = "no-store"
    return response


@require_GET
@_view_json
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
@_view_json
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
@_view_json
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


@require_POST
@_notes_json
def incident_note_view(request):
    """Incident'e analist notu ekler. Gövde: {"incident_id": 4, "text": "..."}; yanıt: eklenen not ve
    incident'in tüm notları."""
    payload, err = _json_body(request)
    if err:
        return err
    if not isinstance(payload, dict):
        return JsonResponse({"error": "geçersiz istek gövdesi"}, status=400)
    try:
        incident_id = int(payload.get("incident_id"))
    except (TypeError, ValueError):
        return JsonResponse({"error": "geçersiz ya da eksik incident_id"}, status=400)
    try:
        note = incident_notes.add(incident_id, request.user, payload.get("text"))
    except incident_notes.NoteError as exc:
        return JsonResponse({"error": str(exc)}, status=exc.status)
    return JsonResponse({"note": incident_notes.as_json(note),
                         "notes": incident_notes.for_incident(note.incident)}, status=201)


@require_GET
@_view_json
def explain_view(request):
    """Açıklanabilir Yapay Zekâ: bir olayın model sınıflandırmalarının NEDEN böyle çıktığını özellik
    bazında açıklar (bkz. core/explain.py, core/agent_tools.py::explain_event_classification) —
    CyberGuard sohbetindeki explain_event_classification aracıyla AYNI motoru çağırır, panelden
    sohbete gitmeden de doğrudan görülebilsin diye (bkz. panel.html)."""
    try:
        event_id = int(request.GET.get("id"))
    except (TypeError, ValueError):
        return JsonResponse({"error": "geçersiz ya da eksik id"}, status=400)
    data = agent_tools.explain_event_classification(event_id)
    if data is None:
        return JsonResponse({"error": "olay bulunamadı"}, status=404)
    response = JsonResponse(data)
    response["Cache-Control"] = "no-store"
    return response


@require_GET
@_view_json
def topology_view(request):
    """Senaryo Analizi panelinin dropdown'ları için: bilinen cihazlar ve firewall kuralları (bkz.
    core/models.py: Device, FirewallRule — elle girilir, admin'den düzenlenir). Salt okunur envanter
    listesi; CyberGuard sohbetindeki simulate_what_if_*/assess_what_if_* araçlarıyla AYNI veriye
    bakar (bkz. core/whatif.py)."""
    # (hedef cihaz, port, protokol) → bu porta bağımlı cihaz sayısı; formda en çok bağımlısı olan servis
    # varsayılan seçilsin ve listede görünsün diye.
    dependents = {}
    for dev_id, port, proto in Dependency.objects.values_list("target_device_id", "target_port", "protocol"):
        dependents[(dev_id, port, proto)] = dependents.get((dev_id, port, proto), 0) + 1
    devices = [
        {
            "id": d.pk, "name": d.name, "ip": d.ip_address, "criticality": d.criticality, "role": d.role,
            # "Bir portu kapatırsam" senaryosunda port elle yazılmasın, cihazın kayıtlı servislerinden seçilsin.
            "services": [
                {"port": s.port, "protocol": s.protocol, "name": s.name,
                 "dependents": dependents.get((d.pk, s.port, s.protocol), 0)}
                for s in sorted(d.services.all(), key=lambda s: (s.port, s.protocol))
            ],
        }
        for d in Device.objects.order_by("name").prefetch_related("services")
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


# Senaryo adı -> core.whatif fonksiyonuna yönlendirme (core/scenario_runs.py'de TEK yerden
# tanımlı — "Senaryoyu kaydet" da aynı eşlemeyi kullanır, iki yerde birbirinden kopmaz). Panelin
# yapılandırılmış formundan VE CyberGuard sohbetindeki simulate_what_if_*/assess_what_if_*
# araçlarından AYNI motor çağrılır — tüm yüzeyler tutarlı sonuç verir (bkz. copilot.py:_run_readonly_tool).
WHAT_IF_SCENARIOS = scenario_runs.SCENARIO_RUNNERS


@require_POST
@_view_json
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


@require_GET
@_view_json
def whatif_stats_view(request):
    """Senaryo Analizi panelinin üst istatistik şeridi için: ağ varlığı/bağımlılık/kayıtlı
    senaryo/yüksek riskli senaryo sayıları. Demo (Sandbox) modunda kaydedilmiş koşular
    (is_demo=True) gerçek ortam istatistiklerine KARIŞTIRILMAZ, hariç tutulur."""
    real_runs = ScenarioRun.objects.filter(is_demo=False)
    response = JsonResponse({
        "network_assets": Device.objects.count(),
        "dependencies": Dependency.objects.count(),
        "saved_scenarios": real_runs.count(),
        "high_risk_scenarios": real_runs.filter(impact_level=ScenarioRun.Impact.HIGH).count(),
    })
    response["Cache-Control"] = "no-store"
    return response


@require_POST
@_scenario_json
def whatif_save_view(request):
    """"Senaryoyu kaydet": İSTEMCİDEN gelen bir sonucu OLDUĞU GİBİ güvenip kaydetmez — aynı
    senaryo+girdiyi core.whatif üzerinden burada YENİDEN çalıştırır (run_and_save), öyle saklar.
    Bu, kaydedilen her ScenarioRun'ın gerçekten core.whatif'in ürettiği bir sonuç olmasını garanti
    eder (sahte/değiştirilmiş bir sonucun veritabanına sızmasını engeller)."""
    try:
        payload = json.loads(request.body or b"{}")
    except json.JSONDecodeError:
        return JsonResponse({"error": "geçersiz istek gövdesi"}, status=400)
    try:
        run = scenario_runs.run_and_save(
            payload.get("scenario"), payload, label=payload.get("label"),
            created_by=f"user:{request.user.pk}",
        )
    except ValueError as exc:
        return JsonResponse({"error": str(exc)}, status=400)
    audit.record(f"user:{request.user.pk}", "whatif_scenario_saved", str(run.pk), "ok", scenario=run.scenario)
    return JsonResponse(scenario_runs.serialize_full(run), status=201)


@require_GET
@_view_json
def whatif_history_view(request):
    """Son simülasyonlar listesi. Demo koşuları varsayılan olarak listelenmez (?is_demo=true ile
    görülebilir) — gerçek ortam geçmişiyle KARIŞTIRILMAMASI için."""
    show_demo = request.GET.get("is_demo", "").lower() == "true"
    try:
        limit = min(100, max(1, int(request.GET.get("limit", 20))))
    except ValueError:
        return JsonResponse({"error": "geçersiz limit"}, status=400)
    qs = ScenarioRun.objects.filter(is_demo=show_demo).order_by("-created_at")[:limit]
    response = JsonResponse({"results": [scenario_runs.serialize_brief(r) for r in qs]})
    response["Cache-Control"] = "no-store"
    return response


@require_http_methods(["GET", "DELETE"])
@_scenario_json
def whatif_history_detail_view(request, run_id):
    """Tek bir kaydın tam ayrıntısı (Karşılaştır/tekrar açma için) ya da silinmesi."""
    run = ScenarioRun.objects.filter(pk=run_id).first()
    if run is None:
        return JsonResponse({"error": "kayıt bulunamadı"}, status=404)
    if request.method == "DELETE":
        run.delete()
        return JsonResponse({"ok": True})
    return JsonResponse(scenario_runs.serialize_full(run))


# ---- Topoloji CRUD: admin'e gitmeden panelden cihaz/servis/bağımlılık/kural yönetimi ----------

def _json_body(request):
    try:
        return json.loads(request.body or b"{}"), None
    except json.JSONDecodeError:
        return None, JsonResponse({"error": "geçersiz istek gövdesi"}, status=400)


@require_GET
@_view_json
def topology_graph_view(request):
    """Scenario Lab'daki "Ağ haritası": senaryodan bağımsız, ağdaki TÜM cihaz ve bağımlılıkları
    (core/topology.py:full_graph) döner — whatif_view'ın aksine girdi almaz, her zaman mevcut
    envanterin tamamını gösterir."""
    return JsonResponse(topology.full_graph())


@require_http_methods(["GET", "POST"])
@_inventory_json
def devices_view(request):
    if request.method == "GET":
        return JsonResponse({"results": [topology.serialize_device(d) for d in Device.objects.order_by("name")]})
    payload, err = _json_body(request)
    if err:
        return err
    try:
        device = topology.create_device(payload)
    except ValueError as exc:
        return JsonResponse({"error": str(exc)}, status=400)
    return JsonResponse(topology.serialize_device(device), status=201)


@require_http_methods(["GET", "PATCH", "DELETE"])
@_inventory_json
def device_detail_view(request, device_id):
    device = Device.objects.filter(pk=device_id).first()
    if device is None:
        return JsonResponse({"error": "cihaz bulunamadı"}, status=404)
    if request.method == "GET":
        return JsonResponse(topology.serialize_device(device))
    if request.method == "DELETE":
        device.delete()
        return JsonResponse({"ok": True})
    payload, err = _json_body(request)
    if err:
        return err
    try:
        device = topology.update_device(device, payload)
    except ValueError as exc:
        return JsonResponse({"error": str(exc)}, status=400)
    return JsonResponse(topology.serialize_device(device))


@require_POST
@_inventory_json
def device_services_view(request, device_id):
    device = Device.objects.filter(pk=device_id).first()
    if device is None:
        return JsonResponse({"error": "cihaz bulunamadı"}, status=404)
    payload, err = _json_body(request)
    if err:
        return err
    try:
        service = topology.create_device_service(device, payload)
    except ValueError as exc:
        return JsonResponse({"error": str(exc)}, status=400)
    return JsonResponse(topology.serialize_device_service(service), status=201)


@require_http_methods(["DELETE"])
@_inventory_json
def device_service_detail_view(request, device_id, service_id):
    deleted, _ = DeviceService.objects.filter(pk=service_id, device_id=device_id).delete()
    if not deleted:
        return JsonResponse({"error": "servis bulunamadı"}, status=404)
    return JsonResponse({"ok": True})


@require_http_methods(["GET", "POST"])
@_inventory_json
def dependencies_view(request):
    if request.method == "GET":
        qs = Dependency.objects.select_related("source_device", "target_device").order_by("source_device__name")
        return JsonResponse({"results": [topology.serialize_dependency(d) for d in qs]})
    payload, err = _json_body(request)
    if err:
        return err
    try:
        dep = topology.create_dependency(payload)
    except ValueError as exc:
        return JsonResponse({"error": str(exc)}, status=400)
    return JsonResponse(topology.serialize_dependency(dep), status=201)


@require_http_methods(["DELETE"])
@_inventory_json
def dependency_detail_view(request, dependency_id):
    deleted, _ = Dependency.objects.filter(pk=dependency_id).delete()
    if not deleted:
        return JsonResponse({"error": "bağımlılık bulunamadı"}, status=404)
    return JsonResponse({"ok": True})


@require_http_methods(["GET", "POST"])
@_inventory_json
def firewall_rules_view(request):
    if request.method == "GET":
        qs = FirewallRule.objects.order_by("priority", "id")
        return JsonResponse({"results": [topology.serialize_firewall_rule(r) for r in qs]})
    payload, err = _json_body(request)
    if err:
        return err
    try:
        rule = topology.create_firewall_rule(payload)
    except ValueError as exc:
        return JsonResponse({"error": str(exc)}, status=400)
    return JsonResponse(topology.serialize_firewall_rule(rule), status=201)


@require_http_methods(["GET", "PATCH", "DELETE"])
@_inventory_json
def firewall_rule_detail_view(request, rule_id):
    rule = FirewallRule.objects.filter(pk=rule_id).first()
    if rule is None:
        return JsonResponse({"error": "kural bulunamadı"}, status=404)
    if request.method == "GET":
        return JsonResponse(topology.serialize_firewall_rule(rule))
    if request.method == "DELETE":
        rule.delete()
        return JsonResponse({"ok": True})
    payload, err = _json_body(request)
    if err:
        return err
    try:
        rule = topology.update_firewall_rule(rule, payload)
    except ValueError as exc:
        return JsonResponse({"error": str(exc)}, status=400)
    return JsonResponse(topology.serialize_firewall_rule(rule))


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


def _short_json(value, limit=300):
    """Araç girdisinin saklanacak kısa hâli (sohbet kaydında adımları yeniden göstermek için)."""
    if not isinstance(value, dict):
        return {}
    out = {}
    for key, item in list(value.items())[:8]:
        if isinstance(item, (str, int, float, bool)) or item is None:
            out[str(key)[:40]] = item if not isinstance(item, str) else item[:120]
    return out if len(json.dumps(out, ensure_ascii=False, default=str)) <= limit else {}


def _sse_event(data):
    return f"data: {json.dumps(data, ensure_ascii=False, default=str)}\n\n"


@require_POST
@_view_json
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
        return JsonResponse({"error": gettext("mesaj boş olamaz")}, status=400)
    if len(message) > COPILOT_MAX_MESSAGE_CHARS:
        return JsonResponse(
            {"error": gettext("mesaj en fazla %(n)s karakter olabilir") % {"n": COPILOT_MAX_MESSAGE_CHARS}}, status=400
        )
    history = _clean_copilot_history(payload.get("history"))
    conversation_id = payload.get("conversation_id")
    regenerate = payload.get("regenerate") is True

    mode = str(payload.get("mode", copilot.DEFAULT_MODE))
    if mode not in copilot.VALID_MODES:
        return JsonResponse({"error": f"geçersiz mod: {mode}"}, status=400)
    # Model seçici: "auto" (küçük/büyük kuralı) ya da kullanıcının seçtiği sağlayıcı (bkz. core.llm).
    provider = str(payload.get("provider") or "auto")
    if provider not in ("auto", *llm.PROVIDERS):
        return JsonResponse({"error": f"geçersiz sağlayıcı: {provider}"}, status=400)
    if provider != "auto" and not llm.has_key(provider):
        return JsonResponse({"error": gettext("%(provider)s için API anahtarı tanımlı değil") % {"provider": provider}}, status=400)
    # Model yalnızca bir sağlayıcı seçiliyken ve o sağlayıcının izinli listesindeyse kabul edilir.
    model = str(payload.get("model") or "")
    if model and (provider == "auto" or model not in llm.allowed_models(provider)):
        return JsonResponse({"error": f"geçersiz model: {model}"}, status=400)
    if mode == copilot.Mode.RESPONSE and not copilot.user_can_use_response_mode(request.user):
        audit.record(f"user:{request.user.pk}", "cyberguard_response_mode_denied", "",
                     "refused", requested_mode=mode)
        return JsonResponse({"error": gettext("Müdahale modunu kullanma yetkin yok")}, status=403)

    try:
        agent = copilot.get_copilot()
    except ImproperlyConfigured as exc:
        return JsonResponse({"error": str(exc)}, status=503)

    user = request.user
    # Akış, view döndükten sonra tüketilir; arayüz dili o sırada da geçerli kalsın diye saklanır.
    # CyberGuard yanıtı da bu dilde yazar (bkz. copilot._system_prompt).
    language = translation.get_language() or settings.LANGUAGE_CODE

    def _stream():
        with translation.override(language):
            yield from _stream_inner()

    def _stream_inner():
        tool_names = []
        steps = []
        action_ids = []
        assistant_chunks = []
        used = {}
        try:
            for event in agent.reply_stream(history, message, mode=mode, user=user,
                                            provider=None if provider == "auto" else provider,
                                            model=model or None, language=language):
                if event.get("type") == "tool_call":
                    tool_names.append(event.get("name"))
                    steps.append({"name": str(event.get("name", ""))[:64],
                                  "input": _short_json(event.get("input"))})
                    if event.get("action_id"):
                        action_ids.append(event["action_id"])
                elif event.get("type") == "delta":
                    assistant_chunks.append(event.get("text", ""))
                elif event.get("type") == "done":
                    used = {"model": event.get("model") or {}, "usage": event.get("usage") or {}}
                    # Sohbeti otomatik sakla (bkz. core.copilot_conversations) — elle "kaydet" yok;
                    # bu adım başarısız olursa kullanıcıya görünen sohbet akışını BOZMAZ, yalnızca
                    # loglanır (bkz. module docstring: "sohbetler kaybolmasın" ile "sohbet akışı
                    # kesilmesin" ayrı endişelerdir).
                    try:
                        conv = copilot_conversations.append_turn(
                            conversation_id, user_message=message,
                            assistant_text="".join(assistant_chunks),
                            mode=event.get("mode", mode), created_by=f"user:{user.pk}",
                            steps=steps, action_ids=action_ids, replace_last=regenerate,
                        )
                        event = dict(event, conversation_id=conv.pk)
                    except Exception:  # noqa: BLE001 - kayıt hatası sohbeti kesmemeli
                        log.exception("CyberGuard sohbeti kaydedilemedi")
                yield _sse_event(event)
            # Yanıtı fiilen veren model ve jeton kullanımı: Yapay zekâ sekmesindeki kullanım tablosu buradan okur.
            audit.record(f"user:{user.pk}", "cyberguard_chat", "", "ok",
                         mode=mode, tool_calls=tool_names, provider=provider, model=model or "auto",
                         used_provider=used.get("model", {}).get("provider", ""),
                         used_model=used.get("model", {}).get("model", ""),
                         tokens_in=used.get("usage", {}).get("input", 0),
                         tokens_out=used.get("usage", {}).get("output", 0))
        except Exception as exc:  # noqa: BLE001 - model API hatası akışı çökertmemeli
            log.exception("CyberGuard yanıt üretemedi")
            # Hata türünün adı (ör. NotFoundError: yanlış model adı, AuthenticationError: anahtar)
            # sorunu bulmaya yeter; ayrıntılı mesaj (anahtarın bir kısmı olabilir) gösterilmez.
            yield _sse_event({
                "type": "error",
                "error": gettext("asistan şu anda yanıt veremedi, az sonra tekrar dene") + f" ({type(exc).__name__})",
            })

    response = StreamingHttpResponse(_stream(), content_type="text/event-stream")
    response["Cache-Control"] = "no-store"
    response["X-Accel-Buffering"] = "no"  # ileride bir nginx/proxy eklenirse arabelleklemeyi kapatır
    return response


# ---- CyberGuard "Sohbetler": sohbet geçmişi kaybolmasın diye (bkz. core.copilot_conversations) --

@require_http_methods(["GET", "POST"])
@_view_json
def copilot_conversations_view(request):
    """GET: geçmiş sohbetlerin kısa listesi (en son güncellenen önce). POST: boş, yeni bir sohbet
    açar — panelde "+ Yeni sohbet" bunu çağırır; ilk mesaj gönderildiğinde copilot_view zaten
    otomatik bir sohbet oluşturduğundan bu uç yalnızca kullanıcı AÇIKÇA yeni bir sohbete geçmek
    istediğinde kullanılır (devam eden sohbetle karışmasın diye)."""
    if request.method == "GET":
        try:
            limit = min(100, max(1, int(request.GET.get("limit", 30))))
        except ValueError:
            return JsonResponse({"error": "geçersiz limit"}, status=400)
        qs = CopilotConversation.objects.order_by("-updated_at")[:limit]
        return JsonResponse({"results": [copilot_conversations.serialize_brief(c) for c in qs]})
    conv = CopilotConversation.objects.create(created_by=f"user:{request.user.pk}")
    return JsonResponse(copilot_conversations.serialize_full(conv), status=201)


@require_http_methods(["GET", "PATCH", "DELETE"])
@_view_json
def copilot_conversation_detail_view(request, conversation_id):
    """GET: tam mesaj geçmişi (panel yeniden açıldığında/seçildiğinde sohbeti geri yükler).
    PATCH: yalnızca başlık yeniden adlandırılabilir. DELETE: sohbeti siler."""
    conv = CopilotConversation.objects.filter(pk=conversation_id).first()
    if conv is None:
        return JsonResponse({"error": "sohbet bulunamadı"}, status=404)
    if request.method == "DELETE":
        conv.delete()
        return JsonResponse({"ok": True})
    if request.method == "GET":
        return JsonResponse(copilot_conversations.serialize_full(conv))
    payload, err = _json_body(request)
    if err:
        return err
    if "title" in payload:
        conv.title = str(payload["title"]).strip()[:200]
        conv.save(update_fields=["title", "updated_at"])
    return JsonResponse(copilot_conversations.serialize_full(conv))


@require_http_methods(["GET", "POST"])
@_mode_json
def remediation_mode_view(request):
    """Otomatik müdahale kademesi: GET herkese (panel rolü), POST yalnızca Yönetici'ye.
    Gövde: {"mode": "advise|dry_run|enforce", "password": "...", "reason": "..."}. enforce şifre ister."""
    if request.method == "POST":
        try:
            payload = json.loads(request.body or b"{}")
        except json.JSONDecodeError:
            return JsonResponse({"error": "geçersiz istek gövdesi"}, status=400)
        if not isinstance(payload, dict):
            return JsonResponse({"error": "geçersiz istek gövdesi"}, status=400)
        try:
            remediation_mode.set_mode(
                str(payload.get("mode") or ""),
                request.user,
                password=str(payload.get("password") or ""),
                reason=str(payload.get("reason") or ""),
                ip=login_throttle.client_ip(request),
            )
        except remediation_mode.ModeChangeError as exc:
            return JsonResponse({"error": str(exc)}, status=exc.status)
    return JsonResponse(remediation_mode.info(request.user))


# ---- Saldırı tekrarı (bkz. core/replay.py) -------------------------------------------------------
def _replay_error(exc):
    return JsonResponse({"error": exc.message}, status=exc.status)


def _flag(value, default=True):
    if value is None:
        return default
    return str(value).lower() not in ("0", "false", "no", "")


@require_GET
@_replay_json
def replay_state_view(request):
    response = JsonResponse(replay.state())
    response["Cache-Control"] = "no-store"
    return response


@require_GET
@_replay_json
def replay_preview_view(request):
    try:
        data = replay.preview(request.GET.get("sample", ""), _flag(request.GET.get("models")),
                              request.GET.get("speed", replay.DEFAULT_SPEED))
    except replay.ReplayError as exc:
        return _replay_error(exc)
    return JsonResponse(data)


@require_POST
@_replay_json
def replay_start_view(request):
    payload, err = _json_body(request)
    if err:
        return err
    if not isinstance(payload, dict):
        return JsonResponse({"error": "geçersiz istek gövdesi"}, status=400)
    try:
        run = replay.start(request.user, str(payload.get("sample") or ""),
                           payload.get("speed", replay.DEFAULT_SPEED), _flag(payload.get("models")))
    except replay.ReplayError as exc:
        return _replay_error(exc)
    return JsonResponse({"run": replay._run_dict(run)}, status=201)


@require_POST
@_replay_json
def replay_stop_view(request):
    try:
        run = replay.stop(request.user)
    except replay.ReplayError as exc:
        return _replay_error(exc)
    return JsonResponse({"run": replay._run_dict(run)})


@require_POST
@_replay_json
def replay_clear_view(request):
    try:
        removed = replay.clear(request.user)
    except replay.ReplayError as exc:
        return _replay_error(exc)
    return JsonResponse({"removed": removed, "counts": replay.counts()})
