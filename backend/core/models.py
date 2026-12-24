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
    # LSTM bir görüş verdiyse (lstm_score dolu ise): o tahmine giden TAM pencere dizisi (bkz.
    # sensor/rules.py::note_lstm, sensor/client.py::build_event). Açıklanabilir Yapay Zekâ
    # (core/explain.py::lstm_window_sensitivity) backend'de LSTM'i yeniden çalıştırıp "hangi
    # pencere ne kadar etkiliydi" diye sorabilsin diye — `features` TEK pencereyi tutar, bu alan
    # LSTM'in gördüğü TÜM pencereleri (eskiden yeniye) tutar. LSTM kullanılmadıysa/sensör eski
    # sürümdeyse null. Aynı "GÜVENİLMEZ VERİ" uyarısı burası için de geçerlidir.
    lstm_sequence = models.JSONField(null=True, blank=True)
    summary = models.TextField(blank=True)
    incident = models.ForeignKey(
        "Incident", null=True, blank=True, on_delete=models.SET_NULL, related_name="events"
    )
    # Panelden "Saldırı tekrarı" ile oynatılan kayıtlı lab trafiğinden geldi (bkz. core/replay.py).
    # Gerçek trafikle karışmasın diye ayrı incident'e bağlanır, eylemleri hiçbir kademede gerçekten
    # uygulanmaz ve panelden tek tuşla silinebilir.
    is_replay = models.BooleanField(default=False, db_index=True)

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
    # Saldırı tekrarından gelen olayların incident'i (bkz. Event.is_replay). Aynı IP için gerçek ve
    # tekrar incident'leri ayrı tutulur: biri açıkken diğeri de açılabilir.
    is_replay = models.BooleanField(default=False, db_index=True)

    class Meta:
        ordering = ["-last_seen", "-id"]
        constraints = [
            models.UniqueConstraint(
                fields=["source_ip", "is_replay"],
                condition=models.Q(status__in=["new", "investigating", "confirmed"]),
                name="one_open_incident_per_ip",
            )
        ]

    def __str__(self):
        return f"incident #{self.pk} {self.source_ip} [{self.status}]"


class IncidentNote(models.Model):
    """Analistin incident'e yazdığı kısa not (ör. "Lab saldırısı, sunucu sahibine haber verildi").

    Notlar düzenlenmez ve panelden silinmez: bir olay kaydının parçasıdırlar ve her biri yazanıyla
    denetim kaydına da düşer (bkz. core/incident_notes.py). Hesap silinse bile yazanın adı kalır."""

    incident = models.ForeignKey(Incident, on_delete=models.CASCADE, related_name="notes")
    author = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name="+")
    author_name = models.CharField(max_length=150)
    text = models.TextField(max_length=1000)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["created_at", "id"]

    def __str__(self):
        return f"#{self.incident_id} · {self.author_name}"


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
    # Öneri anında, UYGULAMADAN ÖNCE core.whatif (Cyber Digital Twin) üzerinde hesaplanmış
    # öngörülen etki (bkz. core/actions.py:_predicted_impact) — onay ekranında "ajan bunu önerdi,
    # ikizde test ettik, etkisi bu" diye gösterilir. BLOCK_IP/ISOLATE_HOST dışında (CONFIG_FIX) ya
    # da hesap başarısız olursa None: bu alanın boş olması önerinin reddedildiği anlamına gelmez.
    predicted_impact = models.JSONField(null=True, blank=True)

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


class Device(models.Model):
    """What-If Analizi için ağdaki bir cihaz/host (bkz. core/topology.py, core/whatif.py).

    Elle girilir (admin panelinden) — sistemde gerçek bir ağ keşfi/envanteri yoktur; bu, kullanıcının
    kendi laboratuvar ağının BİLİNEN gerçeği olarak kabul edilir. Bağımlılıklar (Dependency) ayrıca
    Event geçmişinden otomatik da çıkarılabilir (bkz. core/topology.refresh_observed_dependencies),
    ama cihaz envanterinin kendisi her zaman elle girilir."""

    class Criticality(models.TextChoices):
        LOW = "low", "Düşük"
        MEDIUM = "medium", "Orta"
        HIGH = "high", "Yüksek"
        CRITICAL = "critical", "Kritik"

    name = models.CharField(max_length=128, unique=True)
    ip_address = models.GenericIPAddressField(unique=True)
    role = models.CharField(max_length=64, blank=True, help_text="ör. web sunucu, veritabanı, sensör")
    criticality = models.CharField(max_length=8, choices=Criticality.choices, default=Criticality.MEDIUM)
    description = models.TextField(blank=True)
    os_name = models.CharField(max_length=64, blank=True, help_text="ör. Ubuntu, Windows Server")
    os_version = models.CharField(max_length=64, blank=True, help_text="ör. 22.04, 2022")

    class Meta:
        ordering = ["name"]

    def __str__(self):
        return f"{self.name} ({self.ip_address})"


class DeviceService(models.Model):
    """Bir cihazda çalışan, başka cihazların bağımlı olabileceği bir servis (ör. 5432/tcp postgres).

    Varlık envanterinin yazılım-sürümü kısmı burada tutulur (bkz. Finding); What-If'in bağımlılık
    grafiği de aynı modeli kullanır (bkz. core/topology.py, core/whatif.py)."""

    device = models.ForeignKey(Device, on_delete=models.CASCADE, related_name="services")
    port = models.PositiveIntegerField()
    protocol = models.CharField(max_length=8, default="tcp")
    name = models.CharField(max_length=64, blank=True, help_text="ör. postgres, ssh, http")
    version = models.CharField(max_length=64, blank=True, help_text="ör. 14.9, OpenSSH 9.6")

    class Meta:
        ordering = ["device__name", "port"]
        constraints = [
            models.UniqueConstraint(
                fields=["device", "port", "protocol"], name="unique_device_port_protocol"
            ),
        ]

    def __str__(self):
        label = f" {self.name}" if self.name else ""
        return f"{self.device.name}:{self.port}/{self.protocol}{label}"


class Finding(models.Model):
    """Bir servise bağlı, elle kaydedilmiş bilinen bir CVE (varlık envanterinin "açık bulgu" kısmı).

    Severity/EPSS/KEV burada TUTULMAZ — her zaman core/threat_feeds.py üzerinden canlı sorgulanır
    (bkz. agent_tools.lookup_cve), böylece "ne kadar kritik" için iki ayrı, birbirinden sapabilecek
    kaynak oluşmaz. Bu kayıt yalnızca "bu cihazda bu CVE var, durumu bu" bilgisini tutar.
    """

    class Status(models.TextChoices):
        OPEN = "open", "Açık"
        PATCHED = "patched", "Giderildi"
        ACCEPTED_RISK = "accepted_risk", "Risk kabul edildi"

    service = models.ForeignKey(DeviceService, on_delete=models.CASCADE, related_name="findings")
    cve_id = models.CharField(max_length=20)
    status = models.CharField(max_length=14, choices=Status.choices, default=Status.OPEN)
    notes = models.TextField(blank=True)
    discovered_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-discovered_at"]
        constraints = [
            models.UniqueConstraint(fields=["service", "cve_id"], name="unique_service_cve"),
        ]

    def save(self, *args, **kwargs):
        # threat_feeds.lookup_cve (KEV/EPSS eşleştirmesi) CVE kimliğini her zaman büyük harfle
        # karşılaştırır; burada da normalize edilmezse elle girilen "cve-2024-1234" hiç eşleşmez.
        self.cve_id = self.cve_id.strip().upper()
        super().save(*args, **kwargs)

    def __str__(self):
        return f"{self.cve_id} @ {self.service} ({self.status})"


class Dependency(models.Model):
    """source_device, target_device'ın (varsa belirli bir port/servisteki) hizmetine bağımlıdır
    (ör. web sunucu -> veritabanı:5432). What-If motoru bir port kapatılırsa/host izole edilirse
    hangi cihazların etkileneceğini bu grafiği gezerek bulur (bkz. core/whatif.py).

    source=MANUAL: admin'den elle girilmiş, güvenilir bağımlılık.
    source=OBSERVED: core.topology.refresh_observed_dependencies() tarafından mevcut Event
    kayıtlarından (sensörün gözlemlediği trafik) otomatik çıkarılmış, DOĞRULANMAMIŞ bağımlılık —
    yalnızca bu projedeki saldırı/anomali olarak işaretlenmiş trafiği yansıtır (sensör normal
    trafiğin tam günlüğünü tutmaz), bu yüzden what-if sonuçlarında MANUAL'dan ayrı ve daha
    düşük güvenilirlikte sunulur."""

    class Source(models.TextChoices):
        MANUAL = "manual", "Elle girildi"
        OBSERVED = "observed", "Gözlemlendi (doğrulanmamış)"

    class Criticality(models.TextChoices):
        SOFT = "soft", "Esnek (alternatifi var)"
        HARD = "hard", "Zorunlu (alternatifsiz)"

    source_device = models.ForeignKey(Device, on_delete=models.CASCADE, related_name="depends_on")
    target_device = models.ForeignKey(Device, on_delete=models.CASCADE, related_name="depended_on_by")
    target_port = models.PositiveIntegerField(null=True, blank=True, help_text="Boşsa cihazın tamamı")
    protocol = models.CharField(max_length=8, default="tcp")
    criticality = models.CharField(max_length=8, choices=Criticality.choices, default=Criticality.HARD)
    source = models.CharField(max_length=8, choices=Source.choices, default=Source.MANUAL)
    description = models.TextField(blank=True)
    # Yalnızca source=OBSERVED için anlamlı: kaç kez gözlemlendi, en son ne zaman.
    observation_count = models.PositiveIntegerField(default=0)
    last_observed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["source_device__name", "target_device__name"]
        constraints = [
            models.UniqueConstraint(
                fields=["source_device", "target_device", "target_port", "protocol", "source"],
                name="unique_dependency_edge",
            ),
        ]

    def __str__(self):
        port = f":{self.target_port}" if self.target_port else ""
        return f"{self.source_device.name} -> {self.target_device.name}{port} [{self.source}]"


class FirewallRule(models.Model):
    """Mevcut (varsayılan) firewall politikasının elle girilmiş, statik bir temsili — What-If
    motorunun "bu kuralı değiştirirsem hangi bağlantılar kesilir?" sorusunu cevaplaması için.
    core.actions.Action'daki dinamik block_ip/isolate_host önerilerinden FARKLI bir şeydir: bu,
    CyberGuard'ın önerdiği değil, ağda zaten var olan statik kuralların envanteridir.

    Değerlendirme: priority küçükten büyüğe sıralı gezilir, source/destination/port/protocol ile
    eşleşen İLK etkin (enabled) kural kazanır (gerçek firewall'lardaki gibi). Eşleşen kural yoksa
    varsayılan DENY kabul edilir — whitelist modeli (bkz. core/whatif.py:effective_action_for_flow)."""

    class Action(models.TextChoices):
        ALLOW = "allow", "İzin ver"
        DENY = "deny", "Engelle"

    name = models.CharField(max_length=128)
    source = models.CharField(max_length=64, default="any", help_text="IP/CIDR ya da 'any'")
    destination = models.CharField(max_length=64, default="any", help_text="IP/CIDR ya da 'any'")
    port = models.PositiveIntegerField(null=True, blank=True, help_text="Boşsa tüm portlar")
    protocol = models.CharField(max_length=8, default="tcp")
    action = models.CharField(max_length=8, choices=Action.choices, default=Action.ALLOW)
    priority = models.PositiveIntegerField(default=100, help_text="Küçük sayı önce değerlendirilir")
    enabled = models.BooleanField(default=True)
    description = models.TextField(blank=True)

    class Meta:
        ordering = ["priority", "id"]

    def __str__(self):
        port = self.port if self.port is not None else "*"
        return f"[{self.priority}] {self.source}->{self.destination}:{port}/{self.protocol} {self.action}"


class ScenarioRun(models.Model):
    """Senaryo Analizi (What-If) panelindeki "Senaryoyu kaydet" ile saklanan bir simülasyon kaydı.
    Girdi (`params`) ve SONUÇ (`result`, core.whatif'in döndürdüğü sözlüğün aynısı) olduğu gibi
    saklanır — yeniden hesaplanmaz; "Son simülasyonlar" listesi ve Karşılaştır (Compare) özelliği
    bunun üzerinden çalışır. `operational_risk_score`/`impact_level` sorgulanabilir (istatistik,
    filtreleme) olsun diye `result`'tan ayrıca kopyalanır.

    is_demo=True: panelin Sandbox/Demo modunda çalışırken kaydedilmiş olur (demo verisi istemci
    tarafında üretilir, gerçek Device/Dependency/FirewallRule'a hiç dokunmaz) — gerçek ortam
    istatistikleriyle (ör. "Kayıtlı senaryolar" sayacı) KARIŞTIRILMAMASI için ayrı tutulur."""

    class Scenario(models.TextChoices):
        CLOSE_PORT = "close_port", "Port kapatma"
        ISOLATE_HOST = "isolate_host", "Cihaz izolasyonu"
        FIREWALL_RULE_CHANGE = "firewall_rule_change", "Firewall kuralı değişikliği"
        VULNERABILITY_RISK = "vulnerability_risk", "Güvenlik açığı riski"
        FALSE_POSITIVE_SAFETY = "false_positive_safety", "Yanlış pozitif güvenliği"
        LATERAL_MOVEMENT_RISK = "lateral_movement_risk", "Yanal hareket riski"

    class Impact(models.TextChoices):
        LOW = "low", "Düşük"
        MEDIUM = "medium", "Orta"
        HIGH = "high", "Yüksek"
        UNKNOWN = "unknown", "Bilinmiyor"

    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    created_by = models.CharField(max_length=128, blank=True)
    scenario = models.CharField(max_length=32, choices=Scenario.choices)
    label = models.CharField(max_length=200, blank=True, help_text="Boşsa girdiden otomatik üretilir")
    params = models.JSONField(default=dict)
    result = models.JSONField(default=dict)
    impact_level = models.CharField(max_length=8, choices=Impact.choices, default=Impact.UNKNOWN)
    operational_risk_score = models.PositiveSmallIntegerField(null=True, blank=True)
    is_demo = models.BooleanField(default=False)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.get_scenario_display()} · {self.created_at:%Y-%m-%d %H:%M} · {self.impact_level}"


class CopilotConversation(models.Model):
    """CyberGuard sohbet panelindeki bir konuşmanın saklanmış hâli. Elle bir "kaydet" adımı YOKTUR
    — panel her turun (kullanıcı mesajı + asistan yanıtı) sonunda burayı otomatik oluşturur/günceller
    (bkz. core/copilot_conversations.py:append_turn, views_panel.copilot_view), bu yüzden bir sohbet
    ilk mesajdan itibaren kaybolmaz. `messages`, panelin zaten kullandığı
    [{"role": "user"|"assistant", "content": str}, ...] biçiminin aynısıdır (bkz. core.copilot) —
    ayrı bir şema icat edilmez."""

    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField(auto_now=True, db_index=True)
    created_by = models.CharField(max_length=128, blank=True)
    mode = models.CharField(max_length=16, blank=True, help_text="Son kullanılan çalışma modu (advisor/analyst/response)")
    title = models.CharField(max_length=200, blank=True, help_text="Boşsa ilk mesajdan otomatik üretilir")
    messages = models.JSONField(default=list)

    class Meta:
        ordering = ["-updated_at"]

    def __str__(self):
        return self.title or f"Sohbet #{self.pk}"


class Workspace(models.Model):
    """Tablosu olmayan, yalnızca panel izinlerini taşıyan model (bkz. core/rbac.py).

    Django izinleri bir modele bağlı olmak zorunda; "paneli görüntüleme" ya da "eylem kararı verme"
    hiçbir tek modele ait olmadığı için izinler burada tanımlanır. `managed = False`: veritabanında
    tablo oluşturulmaz, yalnızca izin kayıtları oluşur.
    """

    class Meta:
        managed = False
        default_permissions = ()
        permissions = [
            ("view_workspace", "Güvenlik panelini görüntüleyebilir"),
            ("triage_incident", "Incident kararı verebilir (onayla / yanlış alarm / çöz)"),
            ("decide_action", "Eylem kararı verebilir (onayla / reddet / geri al)"),
            ("manage_inventory", "Envanter, bağımlılık ve firewall kurallarını yönetebilir"),
            ("save_scenarios", "Senaryo analizi sonuçlarını kaydedip silebilir"),
            ("change_remediation_mode", "Otomatik müdahale kademesini panelden değiştirebilir"),
        ]


class FailedLogin(models.Model):
    """Başarısız bir panel girişi (bkz. core/login_throttle.py). Hesap ve IP başına deneme sınırı
    bunlardan sayılır; başarılı giriş o hesabın kayıtlarını siler, eski kayıtlar kendiliğinden temizlenir.

    Kullanıcı adı açık metin saklanmaz: yanlışlıkla kullanıcı adı kutusuna yazılmış bir parola
    veritabanında kalmasın diye anahtarlı bir özeti (HMAC) tutulur.
    """

    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    username_key = models.CharField(max_length=64, db_index=True)
    ip = models.GenericIPAddressField(null=True, blank=True, db_index=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.created_at:%Y-%m-%d %H:%M:%S} {self.ip or '-'}"


class Invitation(models.Model):
    """Bir kişiyi belirli bir rolle panele davet eder (bkz. core/invitations.py).

    Kendi kendine kayıt yok: hesabı yönetici davetle açar, kişi tek kullanımlık bağlantıyla kendi
    kullanıcı adını ve şifresini belirler; yönetici şifreyi hiç görmez. Bağlantıdaki belirteç açık
    metin saklanmaz, yalnızca SHA-256 özeti tutulur: veritabanı sızsa da bekleyen davetler kullanılamaz.
    """

    email = models.EmailField("e-posta")
    role = models.CharField("rol", max_length=40)
    token_hash = models.CharField(max_length=64, unique=True, editable=False)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="+",
        verbose_name="davet eden",
    )
    created_at = models.DateTimeField("oluşturulma", auto_now_add=True)
    expires_at = models.DateTimeField("son geçerlilik")
    accepted_at = models.DateTimeField("kabul", null=True, blank=True)
    accepted_user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="+",
        verbose_name="açılan hesap",
    )
    revoked_at = models.DateTimeField("iptal", null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]
        verbose_name = "davet"
        verbose_name_plural = "davetler"

    def __str__(self):
        return f"{self.email} ({self.role})"

    def state(self, now=None):
        from django.utils import timezone

        now = now or timezone.now()
        if self.accepted_at:
            return "accepted"
        if self.revoked_at:
            return "revoked"
        if self.expires_at <= now:
            return "expired"
        return "pending"

    @property
    def is_usable(self):
        return self.state() == "pending"


class PasswordResetRequest(models.Model):
    """Bir "şifremi unuttum" isteği (bkz. core/password_reset.py). Yalnızca istek sınırı için tutulur:
    e-posta adresi açık metin saklanmaz, anahtarlı özeti (HMAC) durur. Bir günden eski kayıtlar silinir."""

    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    email_key = models.CharField(max_length=64, db_index=True)
    ip = models.GenericIPAddressField(null=True, blank=True, db_index=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.created_at:%Y-%m-%d %H:%M:%S} {self.ip or '-'}"


class RuntimeSetting(models.Model):
    """Panelden değiştirilebilen, .env'deki varsayılanın ÜSTÜNE yazan ayarlar (bkz.
    core/remediation_mode.py). Kayıt yoksa .env/settings değeri geçerlidir."""

    key = models.CharField(max_length=64, unique=True)
    value = models.CharField(max_length=200)
    updated_at = models.DateTimeField(auto_now=True)
    updated_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )

    def __str__(self):
        return f"{self.key}={self.value}"


class TwoFactorDevice(models.Model):
    """Bir kullanıcının doğrulama uygulaması (TOTP, RFC 6238; bkz. core/two_factor.py).

    Gizli anahtar, django-otp gibi yaygın uygulamalarda olduğu gibi veritabanında düz tutulur: kodu
    üretebilmek için sunucunun anahtarı okuyabilmesi gerekir. Veritabanına erişen biri kod üretebilir;
    bu, şifre özetlerinin yanında zaten korunması gereken bir veritabanıdır.
    `last_step`, aynı kodun ikinci kez kullanılmasını (tekrar saldırısı) engeller.
    """

    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="two_factor")
    secret = models.CharField(max_length=64)
    created_at = models.DateTimeField(auto_now_add=True)
    last_step = models.BigIntegerField(default=0)
    last_used_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        verbose_name = "iki adımlı doğrulama"
        verbose_name_plural = "iki adımlı doğrulama"

    def __str__(self):
        return f"{self.user} (TOTP)"


class RecoveryCode(models.Model):
    """Telefon kaybolursa tek kullanımlık kurtarma kodu. Yalnızca özeti (SHA-256) saklanır."""

    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="recovery_codes")
    code_hash = models.CharField(max_length=64)
    used_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        indexes = [models.Index(fields=["user", "code_hash"])]


class ReplayRun(models.Model):
    """Panelden başlatılan bir saldırı tekrarı (bkz. core/replay.py): hangi kayıt, hangi hızda,
    kaç tespitin kaçı gönderildi. Tekrar sunucuda arka planda koşar; panel bu kaydı okuyarak ilerlemeyi
    gösterir. `heartbeat` her adımda güncellenir; sunucu yeniden başlarsa yarım kalan koşu bundan anlaşılır."""

    class Status(models.TextChoices):
        RUNNING = "running", "Oynatılıyor"
        DONE = "done", "Bitti"
        STOPPED = "stopped", "Durduruldu"
        INTERRUPTED = "interrupted", "Yarıda kaldı"
        FAILED = "failed", "Başarısız"

    created_at = models.DateTimeField(auto_now_add=True)
    started_by = models.CharField(max_length=64, blank=True)
    sample = models.CharField(max_length=64)
    speed = models.PositiveSmallIntegerField(default=10)
    use_models = models.BooleanField(default=True)
    status = models.CharField(max_length=12, choices=Status.choices, default=Status.RUNNING)
    total = models.PositiveIntegerField(default=0)
    sent = models.PositiveIntegerField(default=0)
    event_ids = models.JSONField(default=list, blank=True)
    heartbeat = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    error = models.CharField(max_length=200, blank=True)

    class Meta:
        ordering = ["-created_at", "-id"]

    def __str__(self):
        return f"replay #{self.pk} {self.sample} [{self.status}]"
