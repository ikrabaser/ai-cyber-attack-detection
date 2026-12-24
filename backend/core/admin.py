from django.contrib import admin

from .models import (
    Action,
    AnalysisRun,
    AuditLog,
    CopilotConversation,
    Dependency,
    Device,
    DeviceService,
    EpssScore,
    Event,
    FailedLogin,
    Finding,
    FirewallRule,
    Incident,
    KnownExploitedVulnerability,
    MaliciousIp,
    ScenarioRun,
)


@admin.register(Event)
class EventAdmin(admin.ModelAdmin):
    list_display = ("id", "created_at", "source_ip", "attack_type", "risk_score", "risk_level", "status")
    list_filter = ("risk_level", "status", "attack_type")
    search_fields = ("source_ip", "target_host", "summary")


@admin.register(Action)
class ActionAdmin(admin.ModelAdmin):
    list_display = ("id", "created_at", "kind", "target", "status", "proposed_by", "requires_approval")
    list_filter = ("kind", "status")
    search_fields = ("target",)
    # Durum değişiklikleri yalnızca politika katmanından (core.actions) yapılır.
    readonly_fields = [f.name for f in Action._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(AuditLog)
class AuditLogAdmin(admin.ModelAdmin):
    list_display = ("created_at", "actor", "verb", "target", "outcome")
    list_filter = ("outcome", "verb")
    search_fields = ("actor", "target")
    readonly_fields = [f.name for f in AuditLog._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(Incident)
class IncidentAdmin(admin.ModelAdmin):
    list_display = ("id", "source_ip", "status", "attack_type", "risk_level", "event_count", "first_seen", "last_seen")
    list_filter = ("status", "risk_level", "attack_type")
    search_fields = ("source_ip",)
    # Durum değişiklikleri yalnızca core.incidents üzerinden yapılır.
    readonly_fields = [f.name for f in Incident._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(AnalysisRun)
class AnalysisRunAdmin(admin.ModelAdmin):
    list_display = ("id", "started_at", "agent", "status", "incident", "event")
    list_filter = ("status", "agent")
    readonly_fields = [f.name for f in AnalysisRun._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


# Aşağıdaki üç model yalnızca günlük otomatik beslemeyle doldurulur (bkz. core/threat_feeds.py);
# elle ekleme/silme yok, yalnızca görüntüleme — Incident/AnalysisRun'daki aynı desen.


@admin.register(KnownExploitedVulnerability)
class KnownExploitedVulnerabilityAdmin(admin.ModelAdmin):
    list_display = ("cve_id", "vendor_project", "product", "date_added", "due_date", "known_ransomware_use")
    list_filter = ("known_ransomware_use",)
    search_fields = ("cve_id", "vendor_project", "product", "vulnerability_name")
    readonly_fields = [f.name for f in KnownExploitedVulnerability._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(EpssScore)
class EpssScoreAdmin(admin.ModelAdmin):
    list_display = ("cve_id", "score", "percentile", "score_date", "fetched_at")
    search_fields = ("cve_id",)
    readonly_fields = [f.name for f in EpssScore._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(MaliciousIp)
class MaliciousIpAdmin(admin.ModelAdmin):
    list_display = ("ip_address", "malware", "first_seen", "last_online", "fetched_at")
    list_filter = ("malware",)
    search_fields = ("ip_address", "malware")
    readonly_fields = [f.name for f in MaliciousIp._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


# Aşağıdaki dört model What-If Analizi'nin (bkz. core/topology.py, core/whatif.py) veri temelidir.
# Device/DeviceService/FirewallRule tamamen elle girilir (gerçek bir ağ keşfi yoktur — bu, kullanıcının
# kendi laboratuvar ağının bilinen gerçeği). Dependency hem elle girilebilir HEM DE Event geçmişinden
# otomatik üretilir (source=observed, bkz. refresh_observed_dependencies) — otomatik üretilenler de
# admin'den düzenlenebilir/silinebilir (ör. gürültülü/yanlış bir çıkarımı elemek için).


class DeviceServiceInline(admin.TabularInline):
    model = DeviceService
    extra = 1


@admin.register(Device)
class DeviceAdmin(admin.ModelAdmin):
    list_display = ("name", "ip_address", "role", "criticality", "os_name", "os_version")
    list_filter = ("criticality",)
    search_fields = ("name", "ip_address", "role", "os_name")
    inlines = [DeviceServiceInline]


@admin.register(Finding)
class FindingAdmin(admin.ModelAdmin):
    list_display = ("cve_id", "service", "status", "discovered_at")
    list_filter = ("status",)
    search_fields = ("cve_id", "service__name", "service__device__name")


@admin.register(Dependency)
class DependencyAdmin(admin.ModelAdmin):
    list_display = (
        "source_device", "target_device", "target_port", "protocol",
        "criticality", "source", "observation_count", "last_observed_at",
    )
    list_filter = ("source", "criticality", "protocol")
    search_fields = ("source_device__name", "target_device__name")
    autocomplete_fields = ("source_device", "target_device")


@admin.register(FirewallRule)
class FirewallRuleAdmin(admin.ModelAdmin):
    list_display = (
        "priority", "name", "source", "destination", "port", "protocol", "action", "enabled",
    )
    list_filter = ("action", "enabled", "protocol")
    search_fields = ("name", "source", "destination")


@admin.register(ScenarioRun)
class ScenarioRunAdmin(admin.ModelAdmin):
    """Yalnızca Senaryo Analizi panelinden ("Senaryoyu kaydet") yazılır — admin'den yeni kayıt
    eklenemez/değiştirilemez, yalnızca incelenir ya da (istenirse) silinir."""

    list_display = ("created_at", "scenario", "label", "impact_level", "operational_risk_score", "is_demo", "created_by")
    list_filter = ("scenario", "impact_level", "is_demo")
    search_fields = ("label", "created_by")
    readonly_fields = [f.name for f in ScenarioRun._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False


@admin.register(CopilotConversation)
class CopilotConversationAdmin(admin.ModelAdmin):
    """Yalnızca CyberGuard panelinden (her sohbet turu sonunda otomatik) yazılır — admin'den
    yeni kayıt eklenemez/değiştirilemez, yalnızca incelenir ya da (istenirse) silinir."""

    list_display = ("updated_at", "title", "mode", "created_by", "created_at")
    list_filter = ("mode",)
    search_fields = ("title", "created_by")
    readonly_fields = [f.name for f in CopilotConversation._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False


@admin.register(FailedLogin)
class FailedLoginAdmin(admin.ModelAdmin):
    """Giriş deneme sınırının kayıtları (bkz. core/login_throttle.py). Elle eklenmez/değiştirilmez;
    bir kilidi süresi dolmadan açmak için ilgili kayıtlar silinir (kullanıcı adı özet olarak tutulur,
    IP'ye göre filtrelenebilir)."""

    list_display = ("created_at", "ip", "username_key")
    list_filter = ("ip",)
    readonly_fields = ("created_at", "ip", "username_key")

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False
