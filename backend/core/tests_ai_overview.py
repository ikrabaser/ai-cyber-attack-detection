"""Yapay zekâ sekmesi (core/ai_overview.py, /panel/api/ai/)."""

from datetime import timedelta

from django.test import TestCase, override_settings
from django.utils import timezone

from . import audit
from .models import AnalysisRun, Event
from .testing import make_operator
from .tests import make_event


def team_detail():
    m = lambda model, prov="openai": {"provider": prov, "model": model, "tier": "small", "reason": "x", "fallback": False}
    return {"team": [
        {"agent": "triage", "status": "done", "decision": "investigate", "duration_ms": 2000,
         "model": m("gpt-6-luna"), "usage": {"input": 900, "output": 120}, "tool_calls": [], "text": "x"},
        {"agent": "investigator", "status": "done", "duration_ms": 6000,
         "model": m("claude-sonnet-5-6", "anthropic"), "usage": {"input": 3000, "output": 400}, "tool_calls": [], "text": "y"},
        {"agent": "responder", "status": "done", "duration_ms": 4000, "model": m("claude-sonnet-5-6", "anthropic"),
         "usage": {"input": 2500, "output": 300},
         "tool_calls": [{"name": "propose_action", "input": {}, "result": "{}"}], "text": "z"},
        {"agent": "reporter", "status": "done", "duration_ms": 1000, "model": m("gpt-6-luna"),
         "usage": {"input": 700, "output": 90}, "tool_calls": [], "text": "rapor"},
    ]}


@override_settings(AGENT_BACKEND="core.ai_team.TeamAgent", ANTHROPIC_API_KEY="sk-ant-test-0123456789abcdef",
                   OPENAI_API_KEY="", AGENT_MODEL="claude-sonnet-5-6")
class AiOverviewTests(TestCase):
    def setUp(self):
        self.client.force_login(make_operator("ops"))

    def test_overview_aggregates_team_runs_chats_and_usage(self):
        event = make_event(ip="203.0.113.9", level=Event.Level.HIGH)
        AnalysisRun.objects.create(event=event, agent="ai-team", status="ok", summary="rapor", detail=team_detail())
        old = AnalysisRun.objects.create(event=event, agent="ai-team", status="ok", detail=team_detail())
        AnalysisRun.objects.filter(pk=old.pk).update(started_at=timezone.now() - timedelta(days=3))
        audit.record("user:1", "cyberguard_chat", "", "ok", used_provider="openai", used_model="gpt-6-luna",
                     tokens_in=500, tokens_out=50)
        d = self.client.get("/panel/api/ai/").json()
        self.assertEqual(d["config"]["agent_backend"], "team")
        self.assertEqual(d["config"]["providers"], {"anthropic": True, "openai": False})
        self.assertEqual(d["config"]["routes"]["small"]["model"], "claude-haiku-5-5")  # OpenAI yok → Claude küçük
        self.assertEqual(d["counts"], {"investigations": {"team": 1, "single": 0, "rules": 0}, "chats": 1})
        triage = next(s for s in d["agent_stats"] if s["id"] == "triage")
        self.assertEqual((triage["done"], triage["avg_ms"]), (1, 2000))
        run = d["recent_team_runs"][0]
        self.assertEqual((run["decision"], run["proposed"], run["duration_ms"], run["source_ip"]),
                         ("investigate", True, 13000, "203.0.113.9"))
        usage = {u["model"]: u for u in d["usage"]}
        self.assertEqual(usage["gpt-6-luna"], {"provider": "openai", "model": "gpt-6-luna", "calls": 3,
                                               "input": 2100, "output": 260})
        self.assertEqual(usage["claude-sonnet-5-6"]["calls"], 2)
        # 7 günlük aralık eski koşuyu da kapsar.
        week = self.client.get("/panel/api/ai/?hours=168").json()
        self.assertEqual(week["counts"]["investigations"]["team"], 2)

    def test_panel_has_ai_tab(self):
        html = self.client.get("/panel/").content.decode()
        self.assertIn('data-soc-tab="ai"', html)
        self.assertIn('id="ai-agents"', html)
        self.assertIn('"aiOverviewUrl": "/panel/api/ai/"', html)
        # Sohbet görünümü: sol sohbet listesi, ortada CyberGuard'ın taşındığı alan; baloncuk yerinde kalır.
        for marker in ('id="ai-app"', 'id="ai-conv-host"', 'id="ai-chat-host"', 'id="ai-new"',
                       'id="ai-show-overview"', 'id="cg-fab"', "function aiPageEnter", "function aiPageLeave"):
            self.assertIn(marker, html)
        self.assertNotIn("{# ", html)  # şablon yorumu sayfaya sızmasın
        # Asistanın adı CyberFocus AI; ürünün adı (logo, sayfa başlığı) CyberGuard olarak kalır.
        self.assertRegex(html, r'soc-nav-sep[^>]*></span>\s*<button[^>]*data-soc-tab="ai"[^>]*><svg class="cg-mark"[\s\S]*?<span>CyberFocus AI</span>')
        self.assertIn('id="cg-panel-title">CyberFocus AI<', html)
        self.assertIn("cg-logo", html)  # ürün logosu (CYBERGUARD) yerinde

    def test_nav_mark_knows_whether_ai_investigates(self):
        # Menüdeki işaretin yeşil noktası yalnızca olayları bir yapay zekâ ajanı inceliyorsa yanar.
        html = self.client.get("/panel/").content.decode()
        self.assertIn('"aiInvestigates": true', html)
        self.assertIn('class="soc-ai-dot"', html)
        self.assertIn("function aiTrackStep", html)
        with self.settings(AGENT_BACKEND="core.agent.RuleAgent"):
            self.assertIn('"aiInvestigates": false', self.client.get("/panel/").content.decode())

    def test_system_prompt_uses_assistant_name(self):
        from .copilot import _system_prompt
        self.assertIn('Sen "CyberFocus AI" adlısın', _system_prompt("analyst"))

    def test_requires_login(self):
        self.client.logout()
        self.assertIn(self.client.get("/panel/api/ai/").status_code, (302, 401, 403))
