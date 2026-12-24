from django import forms
from django.contrib import admin, messages
from django.contrib.auth import get_user_model
from django.db.models import Q
from django.utils import timezone

from . import audit, invitations, rbac, two_factor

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
    IncidentNote,
    Invitation,
    KnownExploitedVulnerability,
    MaliciousIp,
    ScenarioRun,
    TwoFactorDevice,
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


@admin.register(IncidentNote)
class IncidentNoteAdmin(admin.ModelAdmin):
    """Notlar panelden düzenlenmez ve silinmez. Yönetici yanlışlıkla yazılmış (ör. kişisel veri içeren)
    bir notu buradan silebilir; ekleme ve düzenleme yok."""

    list_display = ("created_at", "incident", "author_name", "text")
    search_fields = ("author_name", "text")
    readonly_fields = [f.name for f in IncidentNote._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def delete_model(self, request, obj):
        audit.record(f"user:{request.user.pk}", "incident_note_deleted", str(obj.incident_id), "ok", note_id=obj.pk)
        super().delete_model(request, obj)

    def delete_queryset(self, request, queryset):
        for obj in queryset:
            audit.record(f"user:{request.user.pk}", "incident_note_deleted", str(obj.incident_id), "ok", note_id=obj.pk)
        super().delete_queryset(request, queryset)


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


class InvitationAddForm(forms.ModelForm):
    """Yeni davet: yalnızca e-posta ve rol. Belirteç ve süre sunucuda üretilir."""

    role = forms.ChoiceField(label="Rol")

    class Meta:
        model = Invitation
        fields = ("email", "role")

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        labels = rbac.role_labels()
        self.fields["role"].choices = [(role, labels[role]) for role in reversed(rbac.ROLE_ORDER)]
        self.fields["role"].initial = rbac.ANALYST

    def clean_email(self):
        email = self.cleaned_data["email"].strip().lower()
        if get_user_model().objects.filter(email__iexact=email).exists():
            raise forms.ValidationError("Bu e-posta adresiyle zaten bir hesap var.")
        if Invitation.objects.filter(
            email__iexact=email, accepted_at__isnull=True, revoked_at__isnull=True,
            expires_at__gt=timezone.now(),
        ).exists():
            raise forms.ValidationError("Bu adrese bekleyen bir davet var; yenisi için önce onu iptal edin.")
        return email


@admin.register(Invitation)
class InvitationAdmin(admin.ModelAdmin):
    """Davetle hesap açma (bkz. core/invitations.py). Davet oluşturulunca bağlantı bir kez gösterilir
    ve e-posta sunucusu ayarlıysa gönderilir. Davetler silinmez, iptal edilir (denetim izi kalsın)."""

    list_display = ("email", "role_label", "status_label", "created_by", "created_at", "expires_at", "accepted_user")
    list_filter = ("role",)
    search_fields = ("email",)
    actions = ("revoke_selected",)
    readonly_fields = (
        "email", "role", "created_by", "created_at", "expires_at", "accepted_at", "accepted_user", "revoked_at",
    )

    STATUS_LABELS = {
        "pending": "Bekliyor",
        "accepted": "Kabul edildi",
        "expired": "Süresi doldu",
        "revoked": "İptal edildi",
    }

    @admin.display(description="rol")
    def role_label(self, obj):
        return rbac.role_labels().get(obj.role, obj.role)

    @admin.display(description="durum")
    def status_label(self, obj):
        return self.STATUS_LABELS[obj.state()]

    def get_form(self, request, obj=None, **kwargs):
        if obj is None:
            kwargs["form"] = InvitationAddForm
        return super().get_form(request, obj, **kwargs)

    def get_readonly_fields(self, request, obj=None):
        return () if obj is None else self.readonly_fields

    def get_fields(self, request, obj=None):
        return ("email", "role") if obj is None else self.readonly_fields

    def has_delete_permission(self, request, obj=None):
        return False

    def save_model(self, request, obj, form, change):
        if change:
            return  # oluşturulduktan sonra değiştirilmez; yalnızca iptal edilir
        try:
            invitation, token = invitations.create(
                form.cleaned_data["email"], form.cleaned_data["role"], created_by=request.user
            )
        except invitations.InvitationError as exc:
            # Form zaten denetliyor; yarış durumunda buraya düşer.
            messages.error(request, str(exc))
            return
        obj.pk = invitation.pk
        obj.__dict__.update({k: v for k, v in invitation.__dict__.items() if not k.startswith("_")})
        url = invitations.invite_url(token)
        try:
            sent = invitations.send(invitation, token)
        except Exception as exc:  # SMTP hatası daveti bozmasın: bağlantı elle iletilebilir
            sent = False
            messages.warning(request, f"E-posta gönderilemedi ({exc.__class__.__name__}).")
        if sent:
            messages.success(request, f"Davet e-postası {invitation.email} adresine gönderildi.")
        messages.info(
            request,
            f"Davet bağlantısı (yalnızca şimdi gösterilir, tek kullanımlık): {url}",
        )

    @admin.action(description="Seçili bekleyen davetleri iptal et")
    def revoke_selected(self, request, queryset):
        count = sum(invitations.revoke(inv, by=request.user) for inv in queryset)
        messages.success(request, f"{count} davet iptal edildi.")


@admin.register(TwoFactorDevice)
class TwoFactorDeviceAdmin(admin.ModelAdmin):
    """İki adımlı doğrulama kayıtları. Telefonunu ve kurtarma kodlarını kaybeden bir kullanıcı için
    yönetici kaydı siler; kullanıcı bir sonraki girişte (rolü zorunlu kılıyorsa hemen) yeniden açar.
    Gizli anahtar burada gösterilmez."""

    list_display = ("user", "created_at", "last_used_at")
    search_fields = ("user__username",)
    fields = ("user", "created_at", "last_used_at")
    readonly_fields = ("user", "created_at", "last_used_at")

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def delete_model(self, request, obj):
        user = obj.user
        two_factor.disable(user)
        audit.record(f"user:{request.user.get_username()}", "two_factor_reset", user.get_username(), "ok")

    def delete_queryset(self, request, queryset):
        for obj in queryset.select_related("user"):
            self.delete_model(request, obj)
