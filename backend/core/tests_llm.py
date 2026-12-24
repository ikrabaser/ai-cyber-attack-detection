"""core.llm: iki sağlayıcı (Claude + OpenAI), küçük/büyük iş yönlendirmesi ve yedeğe düşme.
Gerçek API'ye hiç bağlanmaz; iki SDK'nın da yalnızca kullandığımız kısmı sahtelenir."""

import json
from types import SimpleNamespace
from unittest import mock

from django.core.exceptions import ImproperlyConfigured
from django.test import TestCase, override_settings

from . import llm
from .agent import ClaudeAgent
from .copilot import CopilotAgent, Mode
from .models import Event
from .tests_copilot import _FakeMessageStreamManager, response, text_block

BOTH = dict(ANTHROPIC_API_KEY="sk-ant-test-0123456789abcdef", OPENAI_API_KEY="sk-openai-test-0123456789abcdef",
            AI_SMALL_PROVIDER="openai", AI_LARGE_PROVIDER="anthropic", AI_SMALL_MODEL="", AI_LARGE_MODEL="",
            AGENT_MODEL="claude-sonnet-5", AI_ANTHROPIC_SMALL_MODEL="claude-haiku-5-5",
            AI_OPENAI_SMALL_MODEL="gpt-6-luna", AI_OPENAI_LARGE_MODEL="gpt-6.2-sol")


# ---- OpenAI Responses API sahtesi ---------------------------------------------

def oa_message(text):
    return SimpleNamespace(type="message", content=[SimpleNamespace(type="output_text", text=text)],
                           model_dump=lambda **kw: {"type": "message", "role": "assistant",
                                                     "content": [{"type": "output_text", "text": text}]})


def oa_call(call_id, name, args):
    return SimpleNamespace(type="function_call", call_id=call_id, name=name, arguments=json.dumps(args),
                           model_dump=lambda **kw: {"type": "function_call", "call_id": call_id,
                                                     "name": name, "arguments": json.dumps(args)})


def oa_response(*items):
    return SimpleNamespace(output=list(items))


def oa_client(*responses):
    """responses.create(stream=True) için olay akışı, aksi halde düz yanıt döner."""
    queue = list(responses)

    def create(**kwargs):
        resp = queue.pop(0)
        if isinstance(resp, Exception):
            raise resp
        if not kwargs.get("stream"):
            return resp
        events = []
        for item in resp.output:
            if item.type == "message":
                for part in item.content:
                    events.append(SimpleNamespace(type="response.output_text.delta", delta=part.text))
        events.append(SimpleNamespace(type="response.completed", response=resp))
        return iter(events)

    client = mock.Mock()
    client.responses.create = mock.Mock(side_effect=create)
    return client


def an_client(*responses):
    queue = list(responses)

    def stream(**kwargs):
        resp = queue.pop(0)
        if isinstance(resp, Exception):
            raise resp
        return _FakeMessageStreamManager(resp)

    client = mock.Mock()
    client.messages.stream = mock.Mock(side_effect=stream)
    client.messages.create = mock.Mock(side_effect=lambda **kw: queue.pop(0))
    return client


def use_clients(openai_client=None, anthropic_client=None):
    return mock.patch.object(llm, "_client_for", side_effect=lambda p: openai_client if p == llm.OPENAI else anthropic_client)


class ClassifyTests(TestCase):
    def test_chat(self):
        self.assertEqual(llm.classify_chat("203.0.113.7 kim?", [], Mode.ANALYST), (llm.SMALL, "short_question"))
        self.assertEqual(llm.classify_chat("kısa", [], Mode.RESPONSE)[0], llm.LARGE)
        self.assertEqual(llm.classify_chat("x" * 600, [], Mode.ANALYST), (llm.LARGE, "long_message"))
        self.assertEqual(llm.classify_chat("ok", [{}] * 10, Mode.ANALYST), (llm.LARGE, "long_history"))
        self.assertEqual(llm.classify_chat("Bu olayı ayrıntılı analiz et", [], Mode.ANALYST), (llm.LARGE, "deep_request"))
        self.assertEqual(llm.classify_chat("Write a report on this", [], Mode.ADVISOR)[0], llm.LARGE)
        # "plan" bir sözcüğün içinde geçince (ör. "planlı") değil, başında aranır; "explanation" sayılmaz.
        self.assertEqual(llm.classify_chat("explanation please", [], Mode.ANALYST)[0], llm.SMALL)

    def test_event(self):
        self.assertEqual(llm.classify_event(SimpleNamespace(risk_level="critical")), (llm.LARGE, "high_risk_event"))
        self.assertEqual(llm.classify_event(SimpleNamespace(risk_level="low")), (llm.SMALL, "low_risk_event"))


class PickRouteTests(TestCase):
    @override_settings(**BOTH)
    def test_defaults_small_openai_large_claude(self):
        small, large = llm.pick_route(llm.SMALL), llm.pick_route(llm.LARGE)
        self.assertEqual((small.provider, small.model), ("openai", "gpt-6-luna"))
        self.assertEqual((large.provider, large.model), ("anthropic", "claude-sonnet-5"))

    @override_settings(**{**BOTH, "OPENAI_API_KEY": ""})
    def test_missing_openai_key_falls_back_to_claude_small_model(self):
        r = llm.pick_route(llm.SMALL)
        self.assertEqual((r.provider, r.model), ("anthropic", "claude-haiku-5-5"))

    @override_settings(**{**BOTH, "ANTHROPIC_API_KEY": "degistir-beni-anthropic-api-anahtari"})
    def test_placeholder_key_counts_as_missing(self):
        r = llm.pick_route(llm.LARGE)
        self.assertEqual((r.provider, r.model), ("openai", "gpt-6.2-sol"))

    @override_settings(**{**BOTH, "ANTHROPIC_API_KEY": "", "OPENAI_API_KEY": ""})
    def test_no_key_at_all(self):
        with self.assertRaises(ImproperlyConfigured):
            llm.pick_route(llm.SMALL)
        with self.assertRaises(ImproperlyConfigured):
            CopilotAgent()
        with self.assertRaises(ImproperlyConfigured):
            ClaudeAgent()

    @override_settings(**{**BOTH, "AI_SMALL_PROVIDER": "anthropic", "AI_LARGE_PROVIDER": "openai",
                          "AI_SMALL_MODEL": "claude-haiku-5-5", "AI_LARGE_MODEL": "gpt-6.3-astra"})
    def test_roles_can_be_swapped_and_models_overridden(self):
        self.assertEqual(llm.pick_route(llm.SMALL).model, "claude-haiku-5-5")
        self.assertEqual(llm.pick_route(llm.LARGE).model, "gpt-6.3-astra")

    @override_settings(**{**BOTH, "OPENAI_API_KEY": "", "AI_SMALL_MODEL": "gpt-6-luna"})
    def test_model_override_not_sent_to_the_other_provider(self):
        self.assertEqual(llm.pick_route(llm.SMALL).model, "claude-haiku-5-5")


@override_settings(**BOTH)
class OpenAISessionTests(TestCase):
    def test_tool_roundtrip_in_responses_format(self):
        client = oa_client(oa_response(oa_call("c1", "get_event", {"event_id": 3})), oa_response(oa_message("Bitti.")))
        route = llm.Route(llm.SMALL, llm.OPENAI, "gpt-6-luna")
        tools = [{"name": "get_event", "description": "olay", "input_schema": {"type": "object", "properties": {}}}]
        session = llm.open_session(route, "sistem", tools, [{"role": "user", "content": "merhaba"}], client=client)
        turn = session.step()
        self.assertEqual(turn.tool_calls, [("c1", "get_event", {"event_id": 3})])
        session.add_tool_results([("c1", '{"ok": true}')])
        self.assertEqual(session.step().text, "Bitti.")
        first, second = (c.kwargs for c in client.responses.create.call_args_list)
        self.assertEqual(first["tools"][0], {"type": "function", "name": "get_event", "description": "olay",
                                             "parameters": {"type": "object", "properties": {}}})
        self.assertEqual(first["instructions"], "sistem")
        self.assertFalse(first["store"])
        self.assertEqual(first["reasoning"], {"effort": "low"})
        self.assertGreaterEqual(first["max_output_tokens"], 4096)
        self.assertEqual(second["input"][-1], {"type": "function_call_output", "call_id": "c1", "output": '{"ok": true}'})
        self.assertEqual(second["input"][-2]["type"], "function_call")

    def test_no_tools_key_when_mode_has_no_tools(self):
        client = oa_client(oa_response(oa_message("Merhaba.")))
        session = llm.open_session(llm.Route(llm.SMALL, llm.OPENAI, "gpt-6-luna"), "s", [], [], client=client)
        session.step()
        self.assertNotIn("tools", client.responses.create.call_args.kwargs)


@override_settings(**BOTH)
class CopilotRoutingTests(TestCase):
    def test_short_question_goes_to_openai_and_reports_model(self):
        oa = oa_client(oa_response(oa_message("Kısa cevap.")))
        an = an_client()
        with use_clients(oa, an):
            events = list(CopilotAgent().reply_stream([], "203.0.113.7 kim?", mode=Mode.ANALYST))
        self.assertEqual("".join(e["text"] for e in events if e["type"] == "delta"), "Kısa cevap.")
        done = events[-1]
        self.assertEqual(done["model"]["provider"], "openai")
        self.assertEqual(done["model"]["model"], "gpt-6-luna")
        self.assertEqual(done["model"]["reason"], "short_question")
        an.messages.stream.assert_not_called()

    def test_deep_request_goes_to_claude(self):
        oa = oa_client()
        an = an_client(response([text_block("Ayrıntılı rapor.")], "end_turn"))
        with use_clients(oa, an):
            text, _ = CopilotAgent().reply([], "Son saatin raporunu hazırla", mode=Mode.ANALYST)
        self.assertEqual(text, "Ayrıntılı rapor.")
        self.assertEqual(an.messages.stream.call_args.kwargs["model"], "claude-sonnet-5")
        oa.responses.create.assert_not_called()

    def test_provider_error_before_any_output_falls_back_once(self):
        oa = oa_client(RuntimeError("kota bitti"))
        an = an_client(response([text_block("Yedekten cevap.")], "end_turn"))
        with use_clients(oa, an):
            events = list(CopilotAgent().reply_stream([], "selam", mode=Mode.ANALYST))
        self.assertEqual(events[-1]["model"]["provider"], "anthropic")
        self.assertTrue(events[-1]["model"]["fallback"])
        self.assertEqual(an.messages.stream.call_args.kwargs["model"], "claude-haiku-5-5")

    def test_error_after_a_tool_ran_is_not_retried(self):
        oa = oa_client(oa_response(oa_call("c1", "get_open_incidents", {})), RuntimeError("koptu"))
        an = an_client()
        with use_clients(oa, an), self.assertRaises(RuntimeError):
            list(CopilotAgent().reply_stream([], "açık incident var mı", mode=Mode.ANALYST))
        an.messages.stream.assert_not_called()


@override_settings(**BOTH)
class AgentRoutingTests(TestCase):
    def _event(self, level):
        return Event.objects.create(source_ip="203.0.113.9", attack_type="port_scan", risk_score=0.5,
                                    risk_level=level)

    def test_low_risk_event_uses_small_model(self):
        oa = oa_client(oa_response(oa_message("İzlemeye devam.")))
        with use_clients(oa, an_client()):
            agent = ClaudeAgent()
            summary = agent.investigate(self._event(Event.Level.LOW))
        self.assertEqual(summary, "İzlemeye devam.")
        self.assertEqual(agent.last_route.model, "gpt-6-luna")

    def test_high_risk_event_uses_large_model(self):
        an = an_client(response([text_block("Engel öneriyorum.")], "end_turn"))
        with use_clients(oa_client(), an):
            agent = ClaudeAgent()
            agent.investigate(self._event(Event.Level.HIGH))
        self.assertEqual(agent.last_route.provider, "anthropic")
        self.assertEqual(an.messages.create.call_args.kwargs["model"], "claude-sonnet-5")


class PanelModelLineTests(TestCase):
    def test_panel_renders_model_line_for_chat_and_runs(self):
        from .testing import make_operator

        self.client.force_login(make_operator("ops"))
        html = self.client.get("/panel/").content.decode()
        self.assertIn("function renderModelLine(m)", html)
        self.assertIn("bubble.setModel(evt.model)", html)
        self.assertIn("renderModelLine(r.model)", html)


@override_settings(**BOTH)
class ProviderChoiceTests(TestCase):
    def test_chosen_provider_overrides_the_rule_but_keeps_the_size(self):
        oa, an = oa_client(), an_client(response([text_block("Claude kısa cevap.")], "end_turn"))
        with use_clients(oa, an):
            events = list(CopilotAgent().reply_stream([], "selam", mode=Mode.ANALYST, provider="anthropic"))
        model = events[-1]["model"]
        self.assertEqual((model["provider"], model["model"], model["tier"]), ("anthropic", "claude-haiku-5-5", "small"))
        self.assertTrue(model["chosen"])
        oa.responses.create.assert_not_called()

    def test_chosen_provider_error_is_not_silently_switched(self):
        oa, an = oa_client(RuntimeError("kota bitti")), an_client()
        with use_clients(oa, an), self.assertRaises(RuntimeError):
            list(CopilotAgent().reply_stream([], "selam", mode=Mode.ANALYST, provider="openai"))
        an.messages.stream.assert_not_called()

    def test_view_validates_provider_and_panel_exposes_availability(self):
        from .testing import make_operator

        self.client.force_login(make_operator("ops"))
        post = lambda body: self.client.post("/panel/api/copilot/", data=json.dumps(body), content_type="application/json")
        self.assertEqual(post({"message": "selam", "provider": "gemini"}).status_code, 400)
        with override_settings(OPENAI_API_KEY=""):
            resp = post({"message": "selam", "provider": "openai"})
            self.assertEqual(resp.status_code, 400)
            self.assertIn("anahtar", resp.json()["error"])
            html = self.client.get("/panel/").content.decode()
        self.assertIn('"llmProviders": {"anthropic": true, "openai": false}', html)
        self.assertIn('data-cg-provider="openai"', html)
        self.assertIn("provider: cgProvider", html)


@override_settings(**BOTH, AI_ANTHROPIC_MODELS=["claude-haiku-5-5", "claude-sonnet-5-6"],
                   AI_OPENAI_MODELS=["gpt-6-luna", "gpt-4o-mini"])
class ModelChoiceTests(TestCase):
    def test_reasoning_only_for_models_that_support_it(self):
        self.assertTrue(llm.openai_supports_reasoning("gpt-6-luna"))
        self.assertTrue(llm.openai_supports_reasoning("gpt-5.4-mini"))
        self.assertTrue(llm.openai_supports_reasoning("o3"))
        self.assertFalse(llm.openai_supports_reasoning("gpt-4o-mini"))
        self.assertFalse(llm.openai_supports_reasoning("gpt-4.1"))
        client = oa_client(oa_response(oa_message("Tamam.")))
        llm.open_session(llm.Route(llm.SMALL, llm.OPENAI, "gpt-4o-mini"), "s", [], [], client=client).step()
        sent = client.responses.create.call_args.kwargs
        self.assertNotIn("reasoning", sent)
        self.assertNotIn("include", sent)
        self.assertFalse(sent["store"])

    def test_allowed_models_include_the_configured_small_and_large(self):
        self.assertEqual(llm.allowed_models("anthropic"), ["claude-haiku-5-5", "claude-sonnet-5-6", "claude-sonnet-5"])
        self.assertEqual(llm.allowed_models("openai"), ["gpt-6-luna", "gpt-4o-mini", "gpt-6.2-sol"])

    def test_pinned_model_is_used_for_every_message(self):
        an = an_client(response([text_block("Sonnet.")], "end_turn"))
        with use_clients(oa_client(), an):
            events = list(CopilotAgent().reply_stream([], "selam", mode=Mode.ANALYST,
                                                      provider="anthropic", model="claude-sonnet-5-6"))
        self.assertEqual(an.messages.stream.call_args.kwargs["model"], "claude-sonnet-5-6")
        self.assertTrue(events[-1]["model"]["pinned"])

    def test_unknown_model_is_refused(self):
        with self.assertRaises(ValueError):
            llm.chosen_route("openai", llm.SMALL, model="gpt-6.3-astra")

    def test_view_validates_model(self):
        from .testing import make_operator

        self.client.force_login(make_operator("ops"))
        post = lambda body: self.client.post("/panel/api/copilot/", data=json.dumps(body), content_type="application/json")
        self.assertEqual(post({"message": "a", "provider": "openai", "model": "gpt-6.3-astra"}).status_code, 400)
        self.assertEqual(post({"message": "a", "provider": "auto", "model": "gpt-6-luna"}).status_code, 400)
        html = self.client.get("/panel/").content.decode()
        self.assertIn('"llmModels": {"anthropic": ["claude-haiku-5-5", "claude-sonnet-5-6", "claude-sonnet-5"]', html)
        self.assertIn('id="cg-model-list"', html)


class CyberGuardLanguageTests(TestCase):
    def test_widget_follows_interface_language(self):
        from .testing import make_operator

        self.client.force_login(make_operator("ops"))
        self.client.cookies["django_language"] = "en"
        html = self.client.get("/panel/").content.decode()
        self.assertIn('id="copilot-send">Send</button>', html)
        self.assertIn(">Advisor</button>", html)
        self.assertIn("Suggested questions", html)
        self.assertIn("gettext('Şu anda sistemime saldırı var mı?')", html)  # hazır sorular JS çevirisiyle
        self.assertNotIn(">Gönder</button>", html)

    @override_settings(**BOTH)
    def test_english_interface_asks_the_model_to_answer_in_english(self):
        oa = oa_client(oa_response(oa_message("Hi.")), oa_response(oa_message("Merhaba.")))
        with use_clients(oa, an_client()):
            list(CopilotAgent().reply_stream([], "hi", mode=Mode.ANALYST, language="en"))
            list(CopilotAgent().reply_stream([], "selam", mode=Mode.ANALYST, language="tr"))
        en_prompt, tr_prompt = (c.kwargs["instructions"] for c in oa.responses.create.call_args_list)
        self.assertIn("Write every answer in English", en_prompt)
        self.assertNotIn("Write every answer in English", tr_prompt)


class LogAnalyzerSampleTests(TestCase):
    def test_lab_sample_reports_detections_against_what_was_run(self):
        from . import log_analysis

        result = log_analysis.analyze_sample("lab-2026-11-17")
        runs = {r["label"]: r for r in result["lab_runs"]}
        self.assertEqual(set(runs), {"port_scan", "brute_force", "normal"})
        self.assertTrue(all(r["ok"] for r in runs.values()))
        self.assertEqual(runs["normal"]["windows"], 0)
        self.assertGreaterEqual(runs["brute_force"]["windows"], 1)
        # Birikimli runs.jsonl'dan yalnızca kaydın kapsadığı koşu gelir.
        self.assertEqual([r["label"] for r in log_analysis.analyze_sample("lab-2026-12-24")["lab_runs"]], ["brute_force"])

    def test_reasons_follow_the_interface_language(self):
        from django.utils import translation

        from . import log_analysis

        with translation.override("en"):
            self.assertEqual(log_analysis.localize_reason("bağlantıların %100'i başarısız"), "100% of connections failed")
            self.assertEqual(log_analysis.localize_reason("1024 bağlantıyla 1024 farklı porta dokundu"),
                             "touched 1024 different ports in 1024 connections")
            self.assertEqual(log_analysis.localize_reason("bilinmeyen neden"), "bilinmeyen neden")
        with translation.override("tr"):
            self.assertEqual(log_analysis.localize_reason("bağlantıların %100'i başarısız"), "bağlantıların %100'i başarısız")

    def test_view_runs_a_sample_and_refuses_unknown(self):
        from .testing import make_operator

        self.client.force_login(make_operator("ops"))
        ok = self.client.post("/panel/api/log-analyzer/", {"sample": "lab-2026-12-24"})
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(ok.json()["sample"]["id"], "lab-2026-12-24")
        self.assertEqual(self.client.post("/panel/api/log-analyzer/", {"sample": "../../etc"}).status_code, 400)
        html = self.client.get("/panel/").content.decode()
        self.assertIn('"logSamples": [{"id": "lab-2026-11-17"', html)
        self.assertIn('id="loganalyzer-samples"', html)


class IncidentListQuietTests(TestCase):
    def test_open_filter_label_is_not_the_theme_word_and_quiet_state_shows_recent(self):
        from .testing import make_operator

        self.client.force_login(make_operator("ops"))
        self.client.cookies["django_language"] = "en"
        html = self.client.get("/panel/").content.decode()
        self.assertIn('id="inc-open" aria-pressed="true">Open</button>', html)
        self.assertIn('data-theme-choice="light">Light</button>', html)
        self.assertIn('id="inc-note"', html)
        self.assertIn("rows = all.slice(0, INC_RECENT_WHEN_QUIET)", html)


class BrandLogoTests(TestCase):
    def test_logo_and_favicon_on_site_and_panel(self):
        from .testing import make_operator

        for name, ctype in (("favicon.svg", "image/svg+xml"), ("favicon-32.png", "image/png"),
                            ("apple-touch-icon.png", "image/png")):
            resp = self.client.get(f"/site/{name}")
            self.assertEqual(resp.status_code, 200, name)
            self.assertEqual(resp["Content-Type"], ctype)
        login = self.client.get("/login/").content.decode()
        self.assertIn('class="cg-logo"', login)
        self.assertIn('href="/site/favicon.svg?v=', login)
        self.assertIn('sessionStorage.getItem("cg-logo-played")', login)
        self.client.force_login(make_operator("ops"))
        panel = self.client.get("/panel/").content.decode()
        self.assertIn('href="/site/favicon.svg?v=', panel)
        self.assertIn('<span class="cg-sr">CyberGuard</span>', panel)
        self.assertIn("@keyframes cg-mark-in", panel)
        self.assertIn("prefers-reduced-motion: reduce", panel)


class AuditGapFixTests(TestCase):
    def test_live_feed_only_shows_pipeline_steps(self):
        from .testing import make_operator

        self.client.force_login(make_operator("ops"))
        html = self.client.get("/panel/").content.decode()
        self.assertIn("[...steps.values()].filter(isPipelineStep)", html)
        self.assertIn("remediation_mode_changed: [gettext('Kademe'), 'warn']", html)
        self.assertIn("ML_NOISE_LABEL[r.method] || r.method", html)

    @override_settings(AGENT_BACKEND="core.agent.ClaudeAgent", ANTHROPIC_API_KEY="", OPENAI_API_KEY="")
    def test_ai_agent_without_keys_falls_back_to_rules(self):
        from .agent import RuleAgent, get_agent

        with self.assertLogs("core.agent", "WARNING"):
            self.assertIsInstance(get_agent(), RuleAgent)

    def test_ports_bind_locally_and_env_example_enables_ai_agent(self):
        from pathlib import Path

        root = Path(__file__).resolve().parents[2]
        if not (root / "docker-compose.yml").exists():  # konteyner içinde yalnızca backend/ bağlı
            self.skipTest("depo kökü bu ortamda yok")
        compose = (root / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertIn('"${BIND_ADDRESS:-127.0.0.1}:8000:8000"', compose)
        self.assertIn('"${BIND_ADDRESS:-127.0.0.1}:8001:8000"', compose)
        example = (root / ".env.example").read_text(encoding="utf-8")
        self.assertIn("\nAGENT_BACKEND=core.agent.ClaudeAgent", example)
        self.assertIn("\nBIND_ADDRESS=127.0.0.1", example)
