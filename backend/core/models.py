from django.conf import settings
from django.db import models


class Event(models.Model):
    """Sensör katmanının eşiği aşan bir bulgusu. Agent bu olayı inceler."""

    class Level(models.TextChoices):
        LOW = "low", "Düşük"
        MEDIUM = "medium", "Orta"
        HIGH = "high", "Yüksek"

    class Status(models.TextChoices):
        NEW = "new", "Yeni"
        INVESTIGATING = "investigating", "İnceleniyor"
        RESOLVED = "resolved", "Çözüldü"
        DISMISSED = "dismissed", "Yanlış alarm"

    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    source_ip = models.GenericIPAddressField()
    target_host = models.CharField(max_length=255, blank=True)
    attack_type = models.CharField(max_length=64, default="unknown")

    # Model çıktıları (0-1). Hangi katmanın ne dediğini ayrı saklıyoruz ki
    # "XGBoost normal dedi ama Autoencoder anomali dedi" durumları görülebilsin.
    xgb_label = models.CharField(max_length=64, blank=True)
    xgb_score = models.FloatField(null=True, blank=True)
    ae_score = models.FloatField(null=True, blank=True)
    lstm_score = models.FloatField(null=True, blank=True)
    risk_score = models.FloatField()
    risk_level = models.CharField(max_length=8, choices=Level.choices)

    status = models.CharField(
        max_length=16, choices=Status.choices, default=Status.NEW, db_index=True
    )
    # GÜVENİLMEZ VERİ: akış özellikleri ve log alıntıları saldırgan kontrolünde
    # olabilir. Agent'a talimat olarak değil, veri olarak verilmelidir.
    features = models.JSONField(default=dict, blank=True)
    summary = models.TextField(blank=True)
    incident = models.ForeignKey(
        "Incident", null=True, blank=True, on_delete=models.SET_NULL, related_name="events"
    )

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"#{self.pk} {self.attack_type} {self.source_ip} ({self.risk_level})"


class Incident(models.Model):
    """Aynı kaynak IP'nin ardışık olaylarını toplayan soruşturma kaydı.

    Sensör her pencerede yeni olay üretir; incident bunları tek bir saldırı olarak gösterir.
    IP başına en fazla bir açık incident vardır (veritabanı kısıtı).
    """

    class Status(models.TextChoices):
        NEW = "new", "Yeni"
        INVESTIGATING = "investigating", "İnceleniyor"
        CONFIRMED = "confirmed", "Onaylandı"
        FALSE_POSITIVE = "false_positive", "Yanlış alarm"
        RESOLVED = "resolved", "Çözüldü"

    OPEN_STATUSES = (Status.NEW, Status.INVESTIGATING, Status.CONFIRMED)

    source_ip = models.GenericIPAddressField()
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.NEW, db_index=True)
    # En yüksek riskli olaya göre: düzey, skor ve saldırı türü.
    risk_level = models.CharField(max_length=8, choices=Event.Level.choices)
    max_risk = models.FloatField()
    attack_type = models.CharField(max_length=64, default="unknown")
    event_count = models.PositiveIntegerField(default=0)
    first_seen = models.DateTimeField()
    last_seen = models.DateTimeField(db_index=True)
    closed_at = models.DateTimeField(null=True, blank=True)
    decided_by = models.CharField(max_length=64, blank=True)
    decided_at = models.DateTimeField(null=True, blank=True)
    # Ajanın en son özeti (AnalysisRun'dan kopya; listede göstermek için).
    summary = models.TextField(blank=True)

    class Meta:
        ordering = ["-last_seen", "-id"]
        constraints = [
            models.UniqueConstraint(
                fields=["source_ip"],
                condition=models.Q(status__in=["new", "investigating", "confirmed"]),
                name="one_open_incident_per_ip",
            )
        ]

    def __str__(self):
        return f"incident #{self.pk} {self.source_ip} [{self.status}]"


class AnalysisRun(models.Model):
    """Ajanın bir incident (ve olay) üzerindeki tek bir inceleme çalışması."""

    class Status(models.TextChoices):
        RUNNING = "running", "Çalışıyor"
        OK = "ok", "Tamamlandı"
        FAILED = "failed", "Başarısız"

    incident = models.ForeignKey(
        Incident, null=True, blank=True, on_delete=models.CASCADE, related_name="analysis_runs"
    )
    event = models.ForeignKey(
        Event, null=True, blank=True, on_delete=models.SET_NULL, related_name="analysis_runs"
    )
    agent = models.CharField(max_length=64)
    status = models.CharField(max_length=8, choices=Status.choices, default=Status.RUNNING)
    started_at = models.DateTimeField(auto_now_add=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    summary = models.TextField(blank=True)
    detail = models.JSONField(default=dict, blank=True)

    class Meta:
        ordering = ["-started_at", "-id"]

    def __str__(self):
        return f"run #{self.pk} {self.agent} [{self.status}]"


class Action(models.Model):
    """Agent'ın veya sistemin önerdiği / uyguladığı müdahale."""

    class Kind(models.TextChoices):
        BLOCK_IP = "block_ip", "IP engelle"
        ISOLATE_HOST = "isolate_host", "Host izole et"
        CONFIG_FIX = "config_fix", "Yapılandırma düzeltmesi"

    class Status(models.TextChoices):
        PENDING_APPROVAL = "pending_approval", "Onay bekliyor"
        EXECUTED = "executed", "Uygulandı"
        DRY_RUN = "dry_run", "Kuru çalıştırma (uygulanmadı)"
        REJECTED = "rejected", "Reddedildi"
        REFUSED = "refused", "Korumalı hedef, reddedildi"
        EXPIRED = "expired", "Onay süresi doldu"
        ROLLED_BACK = "rolled_back", "Geri alındı"
        FAILED = "failed", "Başarısız"

    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    event = models.ForeignKey(
        Event, null=True, blank=True, on_delete=models.SET_NULL, related_name="actions"
    )
    kind = models.CharField(max_length=16, choices=Kind.choices)
    target = models.CharField(max_length=255)
    params = models.JSONField(default=dict, blank=True)
    status = models.CharField(
        max_length=20, choices=Status.choices, db_index=True
    )
    proposed_by = models.CharField(max_length=64, default="agent")
    requires_approval = models.BooleanField(default=True)

    # Etki süresi (TTL): bittiğinde engel otomatik geri alınır.
    ttl_seconds = models.PositiveIntegerField(null=True, blank=True)
    effect_expires_at = models.DateTimeField(null=True, blank=True)
    # Onay beklerken son tarih; geçerse eylem EXPIRED olur.
    approval_deadline = models.DateTimeField(null=True, blank=True)

    decided_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="+",
    )
    decided_at = models.DateTimeField(null=True, blank=True)
    result = models.JSONField(default=dict, blank=True)

    class Meta:
        ordering = ["-created_at"]
        permissions = [
            ("use_cyberguard_response", "CyberGuard Müdahale modunu kullanabilir (eylem önerebilir)"),
        ]

    def __str__(self):
        return f"#{self.pk} {self.kind} {self.target} [{self.status}]"


class AuditLog(models.Model):
    """Kim, neyi, ne zaman, hangi sonuçla yaptı. Reddedilen denemeler de yazılır."""

    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    actor = models.CharField(max_length=128)
    verb = models.CharField(max_length=64)
    target = models.CharField(max_length=255, blank=True)
    outcome = models.CharField(max_length=32)
    detail = models.JSONField(default=dict, blank=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.created_at:%Y-%m-%d %H:%M:%S} {self.actor} {self.verb} {self.target} -> {self.outcome}"


class KnownExploitedVulnerability(models.Model):
    """CISA KEV: aktif olarak istismar edildiği bilinen CVE'ler (günlük besleme, bkz.
    `core/threat_feeds.py`). THREAT_INTEL_BAD_IPS gibi yalnızca bilgi; hiçbir eylemi
    otomatik tetiklemez, karar vermez."""

    cve_id = models.CharField(max_length=32, primary_key=True)
    vendor_project = models.CharField(max_length=255, blank=True)
    product = models.CharField(max_length=255, blank=True)
    vulnerability_name = models.CharField(max_length=512, blank=True)
    date_added = models.DateField(null=True, blank=True)
    due_date = models.DateField(null=True, blank=True)
    known_ransomware_use = models.BooleanField(default=False)
    short_description = models.TextField(blank=True)
    fetched_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-date_added", "cve_id"]

    def __str__(self):
        return f"{self.cve_id} ({self.product})"


class EpssScore(models.Model):
    """FIRST.org EPSS: bir CVE'nin önümüzdeki 30 günde istismar edilme olasılığı (0-1) ve
    yüzdelik dilimi. Yalnızca KEV'deki CVE'ler için tutulur (bkz. `core/threat_feeds.py`)."""

    cve_id = models.CharField(max_length=32, primary_key=True)
    score = models.FloatField()
    percentile = models.FloatField()
    score_date = models.DateField(null=True, blank=True)
    fetched_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-score"]

    def __str__(self):
        return f"{self.cve_id} epss={self.score:.3f}"


class MaliciousIp(models.Model):
    """abuse.ch Feodo Tracker: botnet C2 olarak işaretlenmiş IP'ler (günlük besleme). Elle
    girilen THREAT_INTEL_BAD_IPS listesine EK; `threat_intel.is_known_bad_ip` ikisine de bakar."""

    ip_address = models.GenericIPAddressField(primary_key=True)
    malware = models.CharField(max_length=64, blank=True)
    first_seen = models.DateField(null=True, blank=True)
    last_online = models.DateField(null=True, blank=True)
    fetched_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-fetched_at"]

    def __str__(self):
        return f"{self.ip_address} ({self.malware})"
