"""MITRE ATT&CK eşlemesi (statik, yalnızca bilgilendirici).

Sensörün kural adından (saldırı türü) bir teknik kimliğine bakar; hiçbir eylemi
etkilemez, karar vermez. İleride korelasyon ve olay raporu katmanında aynı
eşlemeyi kullanmak için burada tutuluyor (bkz. plan Faz C: "Korelasyon ve MITRE
ATT&CK").
"""

from django.db.models import Count, Max

from .models import Incident

ATTCK_TECHNIQUES = {
    "port_scan": {"id": "T1046", "name": "Network Service Discovery", "tactic": "Discovery"},
    "brute_force": {"id": "T1110", "name": "Brute Force", "tactic": "Credential Access"},
}

# MITRE ATT&CK Enterprise'ın 14 taktiği, resmi sırasıyla (attack.mitre.org/matrices/enterprise/).
# Burası SABİT referans veri — sensörün ürettiği/üretemediği teknikten bağımsız. coverage_matrix()
# bu sırayla TÜM taktikleri döner (çoğu boş olsa bile), böylece sistemin saldırı yaşam döngüsünün
# NERESİNDE durduğu dürüstçe görülebilir — yalnızca kapsadığımız 2 taktiği göstermek yanıltıcı olur.
TACTIC_ORDER = [
    "Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence",
    "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery",
    "Lateral Movement", "Collection", "Command and Control", "Exfiltration", "Impact",
]


def attck_for(attack_type):
    """Eşleşme varsa {"id", "name", "tactic"} sözlüğü, yoksa None."""
    return ATTCK_TECHNIQUES.get(str(attack_type or "")) or None


def coverage_matrix():
    """MITRE ATT&CK Enterprise'ın 14 taktiği (TACTIC_ORDER) ve her birinin altında, sensörün
    TANIDIĞI (ATTCK_TECHNIQUES'te eşlemesi olan) tekniklerin TÜM ZAMANLARDAKİ gerçek tetiklenme
    durumu.

    ÖNEMLİ: "kapsama oranı" MITRE'nin TÜM enterprise matrisine göre DEĞİL (o zaman ~200 teknikten
    2'si gibi yanıltıcı/anlamsız bir oran çıkardı), yalnızca sistemin TANIDIĞI teknik sayısına
    göre hesaplanır: "tanıdığımız N teknikten kaçı gerçek trafikte en az bir kez tetiklendi".
    Sensörün henüz tanımadığı teknikler (ki çoğunluğu budur) hiç UYDURULMAZ — yalnızca o taktiğin
    `techniques` listesi boş kalır, bu da taktiğin sensör tarafından henüz kapsanmadığını açıkça
    gösterir.

    Döner: {
        "tactics": [{"tactic": str, "techniques": [{"attack_type", "id", "name",
            "incident_count" (tüm zamanlar), "covered" (incident_count > 0),
            "last_seen" (ISO, yoksa None)}, ...]}, ... 14 taktik, sırayla],
        "known_technique_count": int,
        "covered_technique_count": int (en az bir kez tetiklenmiş),
        "coverage_ratio": float (0-1, known_technique_count 0 ise 0.0),
    }
    """
    stats_by_attack_type = {
        row["attack_type"]: row
        for row in (
            # Saldırı tekrarları sayılmaz: kapsama "gerçek trafikte görüldü" demektir.
            Incident.objects.filter(attack_type__in=ATTCK_TECHNIQUES.keys(), is_replay=False)
            .values("attack_type")
            .annotate(incident_count=Count("id"), last_seen=Max("last_seen"))
        )
    }

    techniques_by_tactic = {}
    covered_technique_count = 0
    for attack_type, technique in ATTCK_TECHNIQUES.items():
        stats = stats_by_attack_type.get(attack_type)
        incident_count = stats["incident_count"] if stats else 0
        last_seen = stats["last_seen"].isoformat() if stats and stats["last_seen"] else None
        covered = incident_count > 0
        if covered:
            covered_technique_count += 1
        techniques_by_tactic.setdefault(technique["tactic"], []).append({
            "attack_type": attack_type,
            "id": technique["id"],
            "name": technique["name"],
            "incident_count": incident_count,
            "covered": covered,
            "last_seen": last_seen,
        })

    known_technique_count = len(ATTCK_TECHNIQUES)
    return {
        "tactics": [
            {"tactic": tactic, "techniques": techniques_by_tactic.get(tactic, [])}
            for tactic in TACTIC_ORDER
        ],
        "known_technique_count": known_technique_count,
        "covered_technique_count": covered_technique_count,
        "coverage_ratio": (
            round(covered_technique_count / known_technique_count, 2)
            if known_technique_count else 0.0
        ),
    }
