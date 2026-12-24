from django.utils import timezone
from procrastinate.contrib.django import app

from . import actions, audit, incidents, llm, realtime, threat_feeds, topology
from .agent import get_agent
from .models import AnalysisRun, Event, Incident


def _start_run(event, agent):
    """İncelemeyi kaydeder; incident 'yeni' ise 'inceleniyor' yapar."""
    name = getattr(agent, "name", None)
    if not isinstance(name, str) or not name:
        name = type(agent).__name__
    run = AnalysisRun.objects.create(incident_id=event.incident_id, event=event, agent=name[:64])
    if event.incident_id:
        moved = Incident.objects.filter(pk=event.incident_id, status=Incident.Status.NEW).update(
            status=Incident.Status.INVESTIGATING
        )
        if moved:
            incidents.publish_state(event.incident_id)
    return run


@app.task(queue="investigate")
def investigate_event(event_id):
    event = Event.objects.get(pk=event_id)
    # Sıradayken incident kapandıysa (yanlış alarm ya da çözüldü) bu durum worker tarafından geri alınmaz.
    Event.objects.filter(pk=event.pk).exclude(
        status__in=[Event.Status.DISMISSED, Event.Status.RESOLVED]
    ).update(status=Event.Status.INVESTIGATING)
    event.refresh_from_db(fields=["status"])

    agent = get_agent()
    run = _start_run(event, agent)
    try:
        summary = agent.investigate(event)
    except Exception as exc:
        run.status = AnalysisRun.Status.FAILED
        run.finished_at = timezone.now()
        run.detail = {"error": type(exc).__name__}  # ayrıntı yalnızca worker loguna gider
        run.save(update_fields=["status", "finished_at", "detail"])
        audit.record("worker", "investigate_event", event.source_ip, "failed",
                     event_id=event.pk, incident_id=event.incident_id, error=type(exc).__name__)
        raise

    event.summary = (summary or event.summary)[:2000]
    event.save(update_fields=["summary"])
    run.status = AnalysisRun.Status.OK
    run.finished_at = timezone.now()
    run.summary = event.summary
    update_fields = ["status", "finished_at", "summary"]
    # last_trace yalnızca ClaudeAgent'ta var (RuleAgent'ta yok -> None). isinstance kontrolü,
    # agent nesnesi testlerde gevşek bir mock (ör. spec'siz MagicMock) olduğunda yanlışlıkla
    # bir Mock nesnesini "trace" sanıp JSON'a yazmaya çalışmayı da engeller.
    trace = getattr(agent, "last_trace", None)
    route = getattr(agent, "last_route", None)
    detail = {}
    if isinstance(trace, list) and trace:
        detail["trace"] = trace
    if isinstance(route, llm.Route):
        detail["model"] = route.describe()
        usage = getattr(agent, "last_usage", None)
        if isinstance(usage, dict):
            detail["usage"] = usage
    team = getattr(agent, "last_team", None)  # yapay zekâ ekibi (core/ai_team.py): ajan ajan ayrıntı
    if isinstance(team, list) and team:
        detail["team"] = team
    if detail:
        run.detail = detail
        update_fields.append("detail")
    run.save(update_fields=update_fields)
    if event.incident_id:
        Incident.objects.filter(pk=event.incident_id).update(summary=event.summary)
        incidents.publish_state(event.incident_id)
    audit.record("worker", "investigate_event", event.source_ip, "done",
                 event_id=event.pk, incident_id=event.incident_id, note=event.summary[:300])
    event.refresh_from_db(fields=["status"])  # inceleme sürerken incident kapanmış olabilir
    realtime.publish(realtime.CHANNEL_FEED, realtime.event_payload(event))


@app.periodic(cron="* * * * *")
@app.task(queue="maintenance")
def close_idle_incidents(timestamp):
    """Her dakika: uzun süredir olay gelmeyen açık incident'leri kapat."""
    return incidents.close_idle()


@app.periodic(cron="* * * * *")
@app.task(queue="maintenance")
def expire_actions(timestamp):
    """Her dakika: onay süresi dolanları kapat, TTL'i dolan engelleri geri al."""
    return actions.expire_due_actions()


@app.periodic(cron="17 3 * * *")
@app.task(queue="maintenance")
def refresh_threat_intel_feeds(timestamp):
    """Günde bir: CISA KEV, FIRST.org EPSS ve abuse.ch Feodo Tracker'ı günceller (bkz.
    threat_feeds.py). Canlı alarm yolunda değildir; yalnızca bu görev dış ağa çıkar."""
    return threat_feeds.refresh_all()


@app.periodic(cron="42 * * * *")
@app.task(queue="maintenance")
def refresh_observed_topology(timestamp):
    """Saatte bir: What-If Analizi'nin OBSERVED bağımlılık kenarlarını Event geçmişinden yeniden
    üretir (bkz. topology.py). MANUAL (elle girilmiş) kayıtlara dokunmaz; dış ağa çıkmaz."""
    return topology.refresh_observed_dependencies()


@app.task(queue="mail")
def send_password_reset_email(email):
    from . import password_reset

    password_reset.send_for_email(email)
