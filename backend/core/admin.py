from django.contrib import admin

from .models import (
    Action,
    AnalysisRun,
    AuditLog,
    EpssScore,
    Event,
    Incident,
    KnownExploitedVulnerability,
    MaliciousIp,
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
