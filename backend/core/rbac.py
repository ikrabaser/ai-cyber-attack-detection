"""Rol tabanlı erişim denetimi (RBAC).

Önceden panelin tek kapısı `is_staff` idi: giren herkes her şeyi yapabiliyordu (yalnızca CyberGuard
Müdahale modu ayrı bir izne bağlıydı). Artık panelde her yetenek ayrı bir Django iznine bağlı ve
izinler rollerle (Django `Group`) dağıtılıyor. `is_staff` yalnızca Django'nun kendi anlamında
kalıyor: /admin/ sayfasına girebilmek.

Roller (SOC personalarından uyarlandı — Tier-1 analist, Tier-2 müdahale, güvenlik mühendisi):

    Viewer             salt okunur: paneli, raporları, olayları görür; hiçbir karar veremez
    Analyst            + incident kararı (onayla / yanlış alarm / çöz) + senaryo kaydetme
    Responder          + eylem kararı (onayla / reddet / geri al) + CyberGuard Müdahale modu
    Security Engineer  görüntüleme + envanter/topoloji/firewall kuralı yönetimi + senaryo kaydetme;
                       eylem ONAYLAMAZ (görev ayrılığı: kuralı yazan, müdahaleyi onaylayan değil)
    Administrator      hepsi + kullanıcı/rol yönetimi, davetler, otomatik müdahale kademesi
                       (/admin/ için ayrıca is_staff gerekir)

Süper kullanıcı Django'nun kuralıyla tüm izinlere sahiptir. Denetim HER ZAMAN sunucuda yapılır
(views_panel, views_centrifugo, actions, incidents, copilot); panelde yetkisiz düğmelerin gizlenmesi
yalnızca kullanım kolaylığıdır, güvenlik sınırı değildir.
"""

from django.utils.translation import gettext

VIEW_WORKSPACE = "core.view_workspace"
TRIAGE_INCIDENT = "core.triage_incident"
DECIDE_ACTION = "core.decide_action"
MANAGE_INVENTORY = "core.manage_inventory"
SAVE_SCENARIOS = "core.save_scenarios"
USE_CYBERGUARD_RESPONSE = "core.use_cyberguard_response"
CHANGE_REMEDIATION_MODE = "core.change_remediation_mode"

# Workspace modelinin Meta.permissions'ı ile aynı codename'ler (bkz. models.py). Açıklamalar
# migration'da da kullanıldığından burada sabit duruyor.
WORKSPACE_PERMISSIONS = [
    ("view_workspace", "Güvenlik panelini görüntüleyebilir"),
    ("triage_incident", "Incident kararı verebilir (onayla / yanlış alarm / çöz)"),
    ("decide_action", "Eylem kararı verebilir (onayla / reddet / geri al)"),
    ("manage_inventory", "Envanter, bağımlılık ve firewall kurallarını yönetebilir"),
    ("save_scenarios", "Senaryo analizi sonuçlarını kaydedip silebilir"),
    ("change_remediation_mode", "Otomatik müdahale kademesini panelden değiştirebilir"),
]

VIEWER = "Viewer"
ANALYST = "Analyst"
RESPONDER = "Responder"
SECURITY_ENGINEER = "Security Engineer"
ADMINISTRATOR = "Administrator"

_VIEW = ["view_workspace"]
_ANALYST = _VIEW + ["triage_incident", "save_scenarios"]
_RESPONDER = _ANALYST + ["decide_action", "use_cyberguard_response"]
_ENGINEER = _VIEW + ["manage_inventory", "save_scenarios"]
_ADMIN_AUTH = [
    "view_user", "add_user", "change_user",
    "view_group", "change_group",
]

# Davetle hesap açma (bkz. core/invitations.py): yalnızca yönetici davet oluşturur ve iptal eder.
_ADMIN_INVITE = ["view_invitation", "add_invitation", "change_invitation"]
# Otomatik müdahale kademesini panelden değiştirme (bkz. core/remediation_mode.py): yalnızca yönetici.
_ADMIN_WORKSPACE = ["change_remediation_mode"]

# rol (Group adı) -> (uygulama etiketi, codename) listesi
ROLE_PERMISSIONS = {
    VIEWER: [("core", c) for c in _VIEW],
    ANALYST: [("core", c) for c in _ANALYST],
    RESPONDER: [("core", c) for c in _RESPONDER],
    SECURITY_ENGINEER: [("core", c) for c in _ENGINEER],
    ADMINISTRATOR: [("core", c) for c in sorted(set(_RESPONDER + _ENGINEER))]
    + [("core", c) for c in _ADMIN_INVITE + _ADMIN_WORKSPACE]
    + [("auth", c) for c in _ADMIN_AUTH],
}

# En yetkiliden en aza: kullanıcının etiketi için ilk eşleşen kullanılır.
ROLE_ORDER = [ADMINISTRATOR, RESPONDER, SECURITY_ENGINEER, ANALYST, VIEWER]

# Rol değişikliğinden önceki (yalnızca is_staff'a dayalı) panel yetkisinin karşılığı: migration,
# mevcut staff kullanıcılarını bu rollere ekler ki güncelleme kimseyi panelden kilitlemesin.
LEGACY_STAFF_ROLES = [ANALYST, RESPONDER, SECURITY_ENGINEER]


def role_labels():
    """Arayüzde gösterilecek, dile göre çevrilmiş rol adları (her çağrıda hesaplanır)."""
    return {
        VIEWER: gettext("Görüntüleyici"),
        ANALYST: gettext("Analist"),
        RESPONDER: gettext("Müdahale sorumlusu"),
        SECURITY_ENGINEER: gettext("Güvenlik mühendisi"),
        ADMINISTRATOR: gettext("Yönetici"),
    }


def can(user, perm):
    return bool(
        user is not None
        and getattr(user, "is_authenticated", False)
        and user.is_active
        and user.has_perm(perm)
    )


def role_of(user):
    """Kullanıcının en yetkili rolünün adı (Group adı); hiçbiri yoksa None.

    Süper kullanıcı rol grubunda olmasa da Administrator sayılır.
    """
    if user is None or not getattr(user, "is_authenticated", False):
        return None
    if user.is_superuser:
        return ADMINISTRATOR
    names = set(user.groups.values_list("name", flat=True))
    for role in ROLE_ORDER:
        if role in names:
            return role
    return None


def role_label(user):
    role = role_of(user)
    if role is None:
        return gettext("Rol atanmamış")
    return role_labels()[role]


def capabilities(user):
    """Panel JS'ine giden yetenek bayrakları — yalnızca düğme gizlemek için."""
    return {
        "triageIncident": can(user, TRIAGE_INCIDENT),
        "decideAction": can(user, DECIDE_ACTION),
        "manageInventory": can(user, MANAGE_INVENTORY),
        "saveScenarios": can(user, SAVE_SCENARIOS),
        "cyberguardResponse": can(user, USE_CYBERGUARD_RESPONSE),
        "changeRemediationMode": can(user, CHANGE_REMEDIATION_MODE),
    }


def sync_roles(group_model, permission_model, missing_ok=False):
    """Rol gruplarını oluştur ve izinlerini ROLE_PERMISSIONS ile birebir eşitle.

    Hem migration'dan (geçmiş modellerle) hem `set_role` komutundan çağrılır; tekrar çalıştırmak
    güvenlidir. Eksik bir izin (ör. auth uygulaması farklıysa) sessizce atlanmaz, hata verir;
    yalnızca geçmiş migration'lar missing_ok=True ile çağırır.
    """
    groups = {}
    for role, perms in ROLE_PERMISSIONS.items():
        group, _ = group_model.objects.get_or_create(name=role)
        wanted = []
        for app_label, codename in perms:
            try:
                wanted.append(
                    permission_model.objects.get(content_type__app_label=app_label, codename=codename)
                )
            except permission_model.DoesNotExist:
                # Yalnızca eski bir migration'dan çağrılırken: o adımda henüz var olmayan modellerin
                # izinleri (ör. davetler, 0014) sonraki migration'da eklenir.
                if not missing_ok:
                    raise
        group.permissions.set(wanted)
        groups[role] = group
    return groups
