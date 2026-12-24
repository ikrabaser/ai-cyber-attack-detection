"""İlişkili incident tespiti (Faz C: "Korelasyon ve MITRE ATT&CK").

Şu an incident'ler yalnızca kaynak IP'ye göre gruplanıyor (bkz. core/incidents.py: IP başına en
fazla bir açık incident). Bu modül, BAĞIMSIZ incident'ler arasında "aynı hedefe farklı kaynak
IP'lerden kısa bir süre içinde gelen saldırılar muhtemelen koordineli/ilişkili olabilir" sinyalini
çıkaran saf, salt okunur bir fonksiyon sağlar. Hiçbir karar almaz, hiçbir şeyi değiştirmez veya
yazmaz; yalnızca panelde/CyberGuard'da gösterilecek bir liste üretir.

Kapsam dışı (şimdilik): kullanıcı/oturum bazlı korelasyon. Sensör Zeek tabanlı ağ akışı
görünürlüğüne dayanır (bkz. sensor/), kimlik/oturum bilgisi hiç toplanmaz; bu yalnızca ayrı bir
veri kaynağı (ör. auth log) eklenirse mümkün olur.
"""

from datetime import timedelta

from django.conf import settings

from . import attck
from .models import Incident


# Bilinen zincirin tek adımı: Keşif (Discovery, port_scan/T1046) -> Kimlik bilgisi erişimi
# (Credential Access, brute_force/T1110) — bkz. core/attck.py, core/triage.py'nin aynı fikri TEK
# incident içinde (aynı IP) uyguladığı _TACTICS/_stage_order. Burası bunu FARKLI IP'ler arasına
# genişletir: bir IP hedefi tarar, kısa süre sonra BAŞKA bir IP aynı hedefe kimlik bilgisi
# denemesi yapar — koordineli/çok kaynaklı bir saldırı altyapısının işareti olabilir. Yeni bir
# taktik/kural eklenirse bu liste de genişletilmeli.
_CHAIN_ORDER = ["Discovery", "Credential Access"]


def _chain_step(earlier_tactic, later_tactic):
    """earlier_tactic, later_tactic: attck.attck_for(...)["tactic"] ya da None. İkisi de bilinen
    zincirde ve ardışıksa (earlier hemen bir önceki adımsa) kısa bir etiket döner, aksi halde
    None — iki incident de aynı taktikteyse ya da sıra tersse (önce kimlik bilgisi, sonra keşif)
    bilerek None döner: bu zincirin yönü sabit, geriye doğru bir "zincir" sayılmaz."""
    if earlier_tactic in _CHAIN_ORDER and later_tactic in _CHAIN_ORDER:
        if _CHAIN_ORDER.index(later_tactic) == _CHAIN_ORDER.index(earlier_tactic) + 1:
            return f"{earlier_tactic} → {later_tactic}"
    return None


def _target_host(incident):
    """Incident'in en son olayının hedef host'u, yoksa None.

    Bir incident'in olayları teorik olarak birden fazla hedefe değebilir (sensör aynı kaynak
    IP'nin farklı hedeflere yaptığı bağlantıları aynı incident'e toplayabilir); en güncel olayın
    hedefini almak, incident listesindeki "attack_type"/"risk_level" özetiyle aynı yaklaşımdır.
    """
    last_event = incident.events.exclude(target_host="").order_by("-created_at").first()
    return last_event.target_host if last_event else None


def related_incidents(incident, window_seconds=None):
    """Aynı hedefe, FARKLI bir kaynak IP'den, zaman bakımından örtüşen diğer açık/kapalı incident'ler.

    "Zaman bakımından örtüşme": bu incident'in [first_seen - pencere, last_seen + pencere] aralığı,
    diğer incident'in [first_seen, last_seen] aralığıyla kesişiyorsa. Pencere varsayılan olarak
    settings.CORRELATION_WINDOW_SECONDS'tır.

    incident'in hiç hedefi yoksa (olayları yoksa ya da target_host hiç dolu değilse) boş liste
    döner — asla hata fırlatmaz, asla uydurma bir eşleşme üretmez.
    """
    target = _target_host(incident)
    if not target:
        return []

    window = timedelta(
        seconds=window_seconds if window_seconds is not None else settings.CORRELATION_WINDOW_SECONDS
    )
    window_start = incident.first_seen - window
    window_end = incident.last_seen + window

    candidates = (
        Incident.objects.filter(events__target_host=target, is_replay=incident.is_replay)
        .exclude(source_ip=incident.source_ip)
        .exclude(pk=incident.pk)
        .filter(first_seen__lte=window_end, last_seen__gte=window_start)
        .distinct()
        .order_by("-last_seen")
    )

    this_tactic = (attck.attck_for(incident.attack_type) or {}).get("tactic")

    rows = []
    for other in candidates:
        other_tactic = (attck.attck_for(other.attack_type) or {}).get("tactic")
        if incident.first_seen <= other.first_seen:
            chain = _chain_step(this_tactic, other_tactic)
        else:
            chain = _chain_step(other_tactic, this_tactic)
        rows.append({
            "incident_id": other.pk,
            "source_ip": other.source_ip,
            "attack_type": other.attack_type,
            "attck": attck.attck_for(other.attack_type),
            "risk_level": other.risk_level,
            "first_seen": other.first_seen,
            "last_seen": other.last_seen,
            "shared_target": target,
            "chain": chain,
        })
    return rows


def related_incidents_json(incident, window_seconds=None):
    """related_incidents ile aynı, ama first_seen/last_seen ISO metne çevrilmiş (JSON'a yazılabilir
    hali). Hem CyberGuard aracı (agent_tools.get_related_incidents) hem panel (incident_detail,
    "İlişkili incident'ler" bölümü) bunu kullanır — tek kaynak."""
    return as_json(related_incidents(incident, window_seconds=window_seconds))


def as_json(related):
    """related_incidents çıktısının JSON'a yazılabilir hâli (zamanlar ISO metin)."""
    return [dict(r, first_seen=r["first_seen"].isoformat(), last_seen=r["last_seen"].isoformat()) for r in related]
