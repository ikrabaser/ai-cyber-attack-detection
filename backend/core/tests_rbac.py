"""Rol tabanlı erişim denetimi (core/rbac.py) testleri.

Her rolün yapabildiği ve yapamadığı, sunucu tarafında (HTTP uç noktaları, Centrifugo RPC, doğrudan
modül çağrıları) ayrı ayrı doğrulanır: paneldeki düğme gizleme bir güvenlik sınırı değildir.
"""

import importlib
import io
import json

from django.apps import apps as global_apps
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.core.management import CommandError, call_command
from django.test import TestCase

from . import actions, incidents, rbac
from .actions import ActionError
from .models import Action, AuditLog, Device, Event, Incident
from .testing import make_operator
from .tests_incident_decisions import make_incident

User = get_user_model()
SECRET = {"HTTP_X_CENTRIFUGO_PROXY_SECRET": "test-proxy-secret"}


def make_event():
    return Event.objects.create(
        source_ip="203.0.113.7", attack_type="ssh_bruteforce", risk_score=0.92, risk_level=Event.Level.HIGH
    )


def rpc(client, user, method, data):
    body = {"user": str(user.pk), "method": method, "data": data}
    return client.post("/centrifugo/rpc/", json.dumps(body), content_type="application/json", **SECRET).json()


class RoleDefinitionTests(TestCase):
    def perms(self, role):
        return {p.codename for p in Group.objects.get(name=role).permissions.all()}

    def test_migration_seeds_exactly_the_defined_roles(self):
        self.assertEqual(
            set(Group.objects.filter(name__in=rbac.ROLE_PERMISSIONS).values_list("name", flat=True)),
            set(rbac.ROLE_PERMISSIONS),
        )
        for role, perms in rbac.ROLE_PERMISSIONS.items():
            self.assertEqual(self.perms(role), {c for _, c in perms}, role)

    def test_engineer_cannot_decide_actions_separation_of_duties(self):
        perms = self.perms(rbac.SECURITY_ENGINEER)
        self.assertIn("manage_inventory", perms)
        self.assertNotIn("decide_action", perms)
        self.assertNotIn("triage_incident", perms)

    def test_viewer_is_read_only(self):
        self.assertEqual(self.perms(rbac.VIEWER), {"view_workspace"})

    def test_role_of_picks_the_most_privileged_role(self):
        user = make_operator("u", roles=[rbac.VIEWER, rbac.RESPONDER])
        self.assertEqual(rbac.role_of(user), rbac.RESPONDER)
        self.assertIsNone(rbac.role_of(User.objects.create_user("norole", password="x")))
        self.assertEqual(rbac.role_of(User.objects.create_superuser("root", password="x")), rbac.ADMINISTRATOR)

    def test_inactive_user_has_no_capability(self):
        user = make_operator("u", roles=[rbac.ADMINISTRATOR], is_active=False)
        self.assertFalse(rbac.can(user, rbac.VIEW_WORKSPACE))
        self.assertFalse(any(rbac.capabilities(user).values()))

    def test_is_staff_alone_no_longer_opens_the_panel(self):
        staff = User.objects.create_user("legacy", password="x", is_staff=True)
        self.assertFalse(rbac.can(staff, rbac.VIEW_WORKSPACE))


class LegacyStaffMigrationTests(TestCase):
    """Migration, rolü olmayan mevcut staff kullanıcılarını eski yetkilerinin karşılığı rollere ekler."""

    def run_seed(self):
        migration = importlib.import_module("core.migrations.0012_rbac_roles")
        migration.seed_roles(global_apps, None)

    def test_existing_staff_keep_their_panel_access(self):
        staff = User.objects.create_user("legacy", password="x", is_staff=True)
        self.run_seed()
        names = set(staff.groups.values_list("name", flat=True))
        self.assertEqual(names, set(rbac.LEGACY_STAFF_ROLES))
        self.assertNotIn(rbac.ADMINISTRATOR, names)  # yeni kullanıcı yönetimi yetkisi verilmez

    def test_users_with_a_role_superusers_and_non_staff_are_untouched(self):
        viewer = make_operator("viewer", roles=[rbac.VIEWER], is_staff=True)
        root = User.objects.create_superuser("root", password="x")
        plain = User.objects.create_user("plain", password="x")
        self.run_seed()
        self.assertEqual(set(viewer.groups.values_list("name", flat=True)), {rbac.VIEWER})
        self.assertFalse(root.groups.exists())
        self.assertFalse(plain.groups.exists())

    def test_seed_is_idempotent(self):
        self.run_seed()
        self.run_seed()
        self.assertEqual(Group.objects.filter(name__in=rbac.ROLE_PERMISSIONS).count(), len(rbac.ROLE_PERMISSIONS))


class PanelEndpointRoleTests(TestCase):
    def setUp(self):
        self.viewer = make_operator("viewer", roles=[rbac.VIEWER])
        self.analyst = make_operator("analyst", roles=[rbac.ANALYST])
        self.engineer = make_operator("engineer", roles=[rbac.SECURITY_ENGINEER])
        self.norole = User.objects.create_user("norole", password="x")

    def create_device(self, user):
        self.client.force_login(user)
        return self.client.post(
            "/panel/api/topology/devices/",
            data=json.dumps({"name": "web", "ip_address": "10.0.0.10"}),
            content_type="application/json",
        )

    def test_every_role_can_read(self):
        for user in (self.viewer, self.analyst, self.engineer):
            self.client.force_login(user)
            for url in ("/panel/api/snapshot/", "/panel/api/topology/devices/", "/panel/api/whatif/history/"):
                self.assertEqual(self.client.get(url).status_code, 200, (user, url))

    def test_user_without_role_gets_403_everywhere(self):
        self.client.force_login(self.norole)
        for url in ("/panel/api/snapshot/", "/panel/api/topology/devices/", "/panel/api/stats/"):
            self.assertEqual(self.client.get(url).status_code, 403, url)

    def test_only_engineer_can_change_inventory_and_denials_are_audited(self):
        for user in (self.viewer, self.analyst):
            self.assertEqual(self.create_device(user).status_code, 403, user)
        self.assertFalse(Device.objects.exists())
        self.assertEqual(AuditLog.objects.filter(verb="permission_denied").count(), 2)
        self.assertEqual(self.create_device(self.engineer).status_code, 201)

    def test_inventory_delete_also_needs_the_permission(self):
        device = Device.objects.create(name="web", ip_address="10.0.0.10")
        self.client.force_login(self.viewer)
        self.assertEqual(self.client.delete(f"/panel/api/topology/devices/{device.pk}/").status_code, 403)
        self.assertTrue(Device.objects.filter(pk=device.pk).exists())

    def test_viewer_cannot_save_scenarios_analyst_can(self):
        Device.objects.create(name="web", ip_address="10.0.0.10")
        body = json.dumps({"scenario": "isolate_host", "device": "web"})
        self.client.force_login(self.viewer)
        self.assertEqual(
            self.client.post("/panel/api/whatif/save/", body, content_type="application/json").status_code, 403
        )
        self.client.force_login(self.analyst)
        self.assertEqual(
            self.client.post("/panel/api/whatif/save/", body, content_type="application/json").status_code, 201
        )

    def test_what_if_computation_stays_read_only_for_viewer(self):
        Device.objects.create(name="web", ip_address="10.0.0.10")
        self.client.force_login(self.viewer)
        resp = self.client.post(
            "/panel/api/whatif/", json.dumps({"scenario": "isolate_host", "device": "web"}),
            content_type="application/json",
        )
        self.assertEqual(resp.status_code, 200)


class PanelPageRoleTests(TestCase):
    def config(self, user):
        self.client.force_login(user)
        resp = self.client.get("/panel/")
        self.assertEqual(resp.status_code, 200)
        body = resp.content.decode()
        start = body.index('id="panel-config"')
        raw = body[body.index(">", start) + 1: body.index("</script>", start)]
        return json.loads(raw), body

    def test_capabilities_follow_the_role(self):
        cfg, body = self.config(make_operator("viewer", roles=[rbac.VIEWER]))
        self.assertEqual(set(cfg["can"]), {"triageIncident", "decideAction", "manageInventory", "saveScenarios", "cyberguardResponse",
                                           "changeRemediationMode"})
        self.assertFalse(any(cfg["can"].values()))
        self.assertNotIn('href="/admin/"', body)  # is_staff değil: Yönetim bağlantısı yok

        cfg, _ = self.config(make_operator("resp", roles=[rbac.RESPONDER]))
        self.assertTrue(cfg["can"]["decideAction"])
        self.assertTrue(cfg["can"]["triageIncident"])
        self.assertFalse(cfg["can"]["manageInventory"])
        self.assertFalse(cfg["can"]["changeRemediationMode"])

    def test_admin_link_only_for_staff(self):
        admin = make_operator("admin", roles=[rbac.ADMINISTRATOR], is_staff=True)
        _, body = self.config(admin)
        self.assertIn('href="/admin/"', body)


class DecisionRoleTests(TestCase):
    def setUp(self):
        self.viewer = make_operator("viewer", roles=[rbac.VIEWER])
        self.analyst = make_operator("analyst", roles=[rbac.ANALYST])
        self.responder = make_operator("responder", roles=[rbac.RESPONDER])
        self.engineer = make_operator("engineer", roles=[rbac.SECURITY_ENGINEER])

    def test_action_decisions_need_decide_action(self):
        action = actions.propose_action(make_event(), "block_ip", "203.0.113.7")
        for user in (self.viewer, self.analyst, self.engineer):
            out = rpc(self.client, user, "ids:approve_action", {"action_id": action.pk})
            self.assertEqual(out["error"]["code"], 403, user)
        action.refresh_from_db()
        self.assertEqual(action.status, Action.Status.PENDING_APPROVAL)
        out = rpc(self.client, self.responder, "ids:approve_action", {"action_id": action.pk})
        self.assertEqual(out["result"]["data"]["status"], "executed")

    def test_policy_layer_rechecks_even_without_rpc(self):
        action = actions.propose_action(make_event(), "block_ip", "203.0.113.7")
        for fn in (actions.approve_action, actions.reject_action, actions.rollback_by_user):
            with self.subTest(fn=fn.__name__), self.assertRaises(ActionError) as ctx:
                fn(action.pk, self.analyst)
            self.assertEqual(ctx.exception.code, 403)
        self.assertTrue(AuditLog.objects.filter(verb="permission_denied", actor=f"user:{self.analyst.pk}").exists())

    def test_incident_triage_needs_triage_incident(self):
        inc = make_incident()
        for user in (self.viewer, self.engineer):
            out = rpc(self.client, user, "ids:confirm_incident", {"incident_id": inc.pk})
            self.assertEqual(out["error"]["code"], 403, user)
        inc.refresh_from_db()
        self.assertEqual(inc.status, Incident.Status.NEW)
        out = rpc(self.client, self.analyst, "ids:confirm_incident", {"incident_id": inc.pk})
        self.assertEqual(out["result"]["data"]["status"], "confirmed")

    def test_incident_module_rechecks_directly(self):
        inc = make_incident()
        with self.assertRaises(incidents.DecisionError) as ctx:
            incidents.decide(inc.pk, self.viewer, "resolve")
        self.assertEqual(ctx.exception.code, 403)

    def test_viewer_can_connect_and_subscribe(self):
        out = self.client.post(
            "/centrifugo/subscribe/", json.dumps({"user": str(self.viewer.pk), "channel": "events:feed"}),
            content_type="application/json", **SECRET,
        ).json()
        self.assertEqual(out, {"result": {}})


class LoginRoleTests(TestCase):
    def login(self, username, password="Parola-123456"):
        return self.client.post("/login/", {"username": username, "password": password})

    def test_any_role_can_sign_in(self):
        make_operator("viewer", password="Parola-123456", roles=[rbac.VIEWER])
        resp = self.login("viewer")
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp["Location"], "/panel/")

    def test_account_without_role_gets_the_same_error_as_a_wrong_password(self):
        User.objects.create_user("norole", password="Parola-123456", is_staff=True)
        make_operator("viewer", password="Parola-123456", roles=[rbac.VIEWER])
        no_role = self.login("norole")
        wrong = self.login("viewer", password="yanlis")
        self.assertEqual(no_role.status_code, 200)
        self.assertNotIn("_auth_user_id", self.client.session)
        # Aynı genel hata: rolsüz hesabın parolasının doğru olduğu sızdırılmaz.
        self.assertEqual(
            no_role.context["form"].non_field_errors(), wrong.context["form"].non_field_errors()
        )


class SetRoleCommandTests(TestCase):
    def test_assigns_and_replaces_roles(self):
        user = make_operator("ikra", roles=[rbac.VIEWER, rbac.ANALYST])
        call_command("set_role", "ikra", "responder", stdout=io.StringIO())
        self.assertEqual(set(user.groups.values_list("name", flat=True)), {rbac.RESPONDER})
        user.refresh_from_db()
        self.assertFalse(user.is_staff)
        self.assertTrue(AuditLog.objects.filter(verb="set_role", target="ikra").exists())

    def test_admin_role_opens_admin_site_others_close_it(self):
        user = User.objects.create_user("ikra", password="x")
        call_command("set_role", "ikra", "admin", stdout=io.StringIO())
        user.refresh_from_db()
        self.assertTrue(user.is_staff)
        call_command("set_role", "ikra", "viewer", stdout=io.StringIO())
        user.refresh_from_db()
        self.assertFalse(user.is_staff)

    def test_superuser_keeps_staff_flag(self):
        root = User.objects.create_superuser("root", password="x")
        call_command("set_role", "root", "viewer", stdout=io.StringIO())
        root.refresh_from_db()
        self.assertTrue(root.is_staff)

    def test_errors_and_list(self):
        User.objects.create_user("ikra", password="x")
        with self.assertRaises(CommandError):
            call_command("set_role", "ikra", "god", stdout=io.StringIO())
        with self.assertRaises(CommandError):
            call_command("set_role", "yok", "viewer", stdout=io.StringIO())
        out = io.StringIO()
        call_command("set_role", "--list", stdout=out)
        self.assertIn("ikra", out.getvalue())
