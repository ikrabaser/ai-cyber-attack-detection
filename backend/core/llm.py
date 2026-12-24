"""İki sağlayıcılı (Anthropic Claude + OpenAI) model katmanı ve küçük/büyük iş yönlendirmesi.

Olay incelemesi (core/agent.py) ve CyberGuard sohbeti (core/copilot.py) modele hep bu modül
üzerinden gider. Her iş önce "küçük" ya da "büyük" diye sınıflandırılır (classify_event,
classify_chat), sonra o sınıfa atanmış sağlayıcı ve model seçilir (pick_route):

    küçük iş → AI_SMALL_PROVIDER (varsayılan openai)    ve AI_SMALL_MODEL (boşsa sağlayıcının küçük modeli)
    büyük iş → AI_LARGE_PROVIDER (varsayılan anthropic) ve AI_LARGE_MODEL (boşsa sağlayıcının büyük modeli)

Bir sağlayıcının anahtarı yoksa o sınıf diğer sağlayıcıya düşer; ikisi de yoksa
ImproperlyConfigured. Bir çağrı hata verirse (ör. sağlayıcı çökmüş, kota bitmiş) aynı iş, henüz
kullanıcıya hiçbir şey gösterilmediyse diğer sağlayıcıyla bir kez daha denenir (fallback_route).

Sınıflandırma kuralları kasıtlı olarak basit ve açıklanabilir: hangi işin neden büyük sayıldığı
her yanıtın yanında (route.reason) gösterilir. Güvenlik kararları bu katmanda VERİLMEZ: model hangi
sağlayıcıdan gelirse gelsin, araç sonuçları injection_guard'dan geçer ve eylem önerileri aynı
politika katmanından (core/actions.py) geçer.

Oturumlar (AnthropicSession, OpenAISession) iki API'nin farklı mesaj biçimlerini kendi içinde
tutar; çağıran taraf yalnızca step() → Turn(text, tool_calls) ve add_tool_results() görür.
"""

import json
import re
from dataclasses import dataclass, field

from django.conf import settings
from django.core.exceptions import ImproperlyConfigured

ANTHROPIC = "anthropic"
OPENAI = "openai"
PROVIDERS = (ANTHROPIC, OPENAI)
SMALL = "small"
LARGE = "large"


def default_model(provider, tier):
    if provider == ANTHROPIC:
        return settings.AI_ANTHROPIC_SMALL_MODEL if tier == SMALL else settings.AGENT_MODEL
    return settings.AI_OPENAI_SMALL_MODEL if tier == SMALL else settings.AI_OPENAI_LARGE_MODEL


def _usable(value):
    # .env.example'daki "degistir-beni..." örnek değeri anahtar sayılmaz (bkz. core/checks.py).
    return bool(value) and "degistir-beni" not in value.lower()


def has_key(provider):
    if provider == ANTHROPIC:
        return _usable(settings.ANTHROPIC_API_KEY or "")
    if provider == OPENAI:
        return _usable(getattr(settings, "OPENAI_API_KEY", "") or "")
    return False


def any_key():
    return any(has_key(p) for p in PROVIDERS)


@dataclass
class Route:
    tier: str
    provider: str
    model: str
    reason: str = ""          # kod: response_mode, long_message, long_history, deep_request,
                              # short_question, high_risk_event, low_risk_event (panel çevirir)
    fallback: bool = False    # ilk sağlayıcı hata verdi, bu ikincisi
    chosen: bool = False      # sağlayıcıyı kullanıcı panelde kendisi seçti (bkz. chosen_route)
    pinned: bool = False      # modeli de kullanıcı seçti; küçük/büyük ayrımı model seçimini etkilemez

    def describe(self):
        return {"tier": self.tier, "provider": self.provider, "model": self.model,
                "reason": self.reason, "fallback": self.fallback, "chosen": self.chosen,
                "pinned": self.pinned}


def _configured_provider(tier):
    value = (settings.AI_SMALL_PROVIDER if tier == SMALL else settings.AI_LARGE_PROVIDER).strip().lower()
    return value if value in PROVIDERS else (OPENAI if tier == SMALL else ANTHROPIC)


def _model_for(tier, provider):
    override = (settings.AI_SMALL_MODEL if tier == SMALL else settings.AI_LARGE_MODEL).strip()
    # Elle verilen model adı yalnızca kendi sağlayıcısına aittir; sınıf diğer sağlayıcıya düştüyse
    # (anahtar yok) o sağlayıcının varsayılan modeli kullanılır, yanlış sağlayıcıya model adı gitmez.
    if override and provider == _configured_provider(tier):
        return override
    return default_model(provider, tier)


def pick_route(tier, reason=""):
    provider = _configured_provider(tier)
    if not has_key(provider):
        other = OPENAI if provider == ANTHROPIC else ANTHROPIC
        if not has_key(other):
            raise ImproperlyConfigured(
                "Yapay zekâ için ANTHROPIC_API_KEY ya da OPENAI_API_KEY tanımlı olmalı (.env)."
            )
        provider = other
    return Route(tier=tier, provider=provider, model=_model_for(tier, provider), reason=reason)


def chosen_route(provider, tier, reason="", model=None):
    """Kullanıcının sohbette kendisi seçtiği sağlayıcı (ve isteğe bağlı model). Model verilmezse
    küçük/büyük ayrımı yine kurala göre yapılır (o sağlayıcının küçük ya da büyük modeli); verilirse
    her mesaj o modele gider — yalnızca allowed_models() listesindekiler kabul edilir (panelden keyfi,
    pahalı bir model adı gönderilemesin). Anahtar yoksa ImproperlyConfigured. Seçim açık olduğu için
    hata durumunda diğer sağlayıcıya sessizce geçilmez."""
    if provider not in PROVIDERS:
        raise ValueError(f"bilinmeyen sağlayıcı: {provider}")
    if not has_key(provider):
        raise ImproperlyConfigured(f"{provider} için API anahtarı tanımlı değil.")
    if model:
        if model not in allowed_models(provider):
            raise ValueError(f"izin verilmeyen model: {model}")
        return Route(tier=tier, provider=provider, model=model, reason=reason, chosen=True, pinned=True)
    return Route(tier=tier, provider=provider, model=_model_for(tier, provider), reason=reason, chosen=True)


def allowed_models(provider):
    """Panelden seçilebilecek modeller: ayarlardaki liste + o sağlayıcının küçük/büyük modelleri."""
    listed = settings.AI_ANTHROPIC_MODELS if provider == ANTHROPIC else settings.AI_OPENAI_MODELS
    models = []
    for m in [*listed, _model_for(SMALL, provider), _model_for(LARGE, provider)]:
        m = (m or "").strip()
        if m and m not in models:
            models.append(m)
    return models


def available_providers():
    """Panelin model seçicisi için: hangi sağlayıcının anahtarı var."""
    return {p: has_key(p) for p in PROVIDERS}


def provider_models():
    """Panelin model listesi için: anahtarı olan her sağlayıcının seçilebilir modelleri."""
    return {p: allowed_models(p) for p in PROVIDERS if has_key(p)}


def fallback_route(route):
    """Aynı iş için diğer sağlayıcı (anahtarı varsa); yoksa None."""
    other = OPENAI if route.provider == ANTHROPIC else ANTHROPIC
    if not has_key(other):
        return None
    return Route(tier=route.tier, provider=other, model=default_model(other, route.tier),
                 reason=route.reason, fallback=True)


# ---- küçük / büyük iş ayrımı -------------------------------------------------

CHAT_LONG_MESSAGE = 500        # karakter
CHAT_LONG_HISTORY = 10         # önceki mesaj sayısı
# Ayrıntılı analiz isteyen sözcükler (tr/en). Küçük harfe çevrilmiş mesajda alt dize olarak aranır.
CHAT_DEEP_WORDS = (
    "rapor", "analiz et", "analiz yap", "ayrıntılı", "detaylı", "karşılaştır", "kök neden",
    "zaman çizelgesi", "plan", "strateji", "senaryo", "değerlendir",
    "report", "analyze", "analyse", "in detail", "compare", "root cause", "timeline", "strategy", "assess",
)


def classify_chat(message, history, mode):
    """CyberGuard sohbeti: (tier, neden kodu). Müdahale modu her zaman büyüktür (eylem önerebilir)."""
    from .copilot import Mode  # döngüsel içe aktarmayı önlemek için

    text = (message or "").lower()
    if mode == Mode.RESPONSE:
        return LARGE, "response_mode"
    if len(message or "") > CHAT_LONG_MESSAGE:
        return LARGE, "long_message"
    if len(history or []) >= CHAT_LONG_HISTORY:
        return LARGE, "long_history"
    for word in CHAT_DEEP_WORDS:
        if re.search(r"(?<!\w)" + re.escape(word), text):
            return LARGE, "deep_request"
    return SMALL, "short_question"


def classify_event(event):
    """Olay incelemesi: yüksek/kritik riskli olay büyük iştir (engelleme önerisi çıkabilir)."""
    level = (getattr(event, "risk_level", "") or "").lower()
    if level in ("high", "critical"):
        return LARGE, "high_risk_event"
    return SMALL, "low_risk_event"


# ---- oturumlar -----------------------------------------------------------------

def _count(usage, *names):
    """Yanıtın kullanım bilgisinden jeton sayısı (yoksa ya da sayı değilse 0)."""
    for name in names:
        value = getattr(usage, name, None)
        if isinstance(value, int) and not isinstance(value, bool):
            return value
    return 0


def add_usage(total, response):
    """Bir yanıtın girdi/çıktı jetonlarını toplama ekler (Yapay zekâ sekmesindeki kullanım tablosu için)."""
    usage = getattr(response, "usage", None)
    total["input"] += _count(usage, "input_tokens", "prompt_tokens")
    total["output"] += _count(usage, "output_tokens", "completion_tokens")


@dataclass
class Turn:
    text: str = ""
    tool_calls: list = field(default_factory=list)  # [(id, name, input_dict)]

    @property
    def wants_tools(self):
        return bool(self.tool_calls)


_clients = {}


def _client_for(provider):
    if provider not in _clients:
        if provider == ANTHROPIC:
            import anthropic

            _clients[provider] = anthropic.Anthropic(api_key=settings.ANTHROPIC_API_KEY)
        else:
            import openai

            _clients[provider] = openai.OpenAI(api_key=settings.OPENAI_API_KEY)
    return _clients[provider]


class AnthropicSession:
    def __init__(self, client, model, system, tools, messages, max_tokens=1024):
        self.client, self.model, self.system, self.tools = client, model, system, tools
        self.messages = list(messages)
        self.max_tokens = max_tokens
        self.usage = {"input": 0, "output": 0}

    def _kwargs(self):
        return dict(model=self.model, max_tokens=self.max_tokens, system=self.system,
                    tools=self.tools, messages=self.messages)

    def step(self):
        return self._finish(self.client.messages.create(**self._kwargs()))

    def iter_step(self):
        """Akışlı tur: ("delta", metin) parçaları, sonunda ("turn", Turn)."""
        with self.client.messages.stream(**self._kwargs()) as stream:
            for chunk in stream.text_stream:
                yield "delta", chunk
            response = stream.get_final_message()
        yield "turn", self._finish(response)

    def _finish(self, response):
        add_usage(self.usage, response)
        # Her turda YENİ liste (eski çağrıların gördüğü geçmiş değişmesin).
        self.messages = self.messages + [{"role": "assistant", "content": response.content}]
        text = "".join(b.text for b in response.content if b.type == "text")
        calls = [(b.id, b.name, b.input) for b in response.content if b.type == "tool_use"]
        if response.stop_reason != "tool_use":
            calls = []
        return Turn(text=text, tool_calls=calls)

    def add_tool_results(self, results):
        self.messages = self.messages + [{"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": call_id, "content": content} for call_id, content in results
        ]}]


def _dump(item):
    return item.model_dump(exclude_none=True) if hasattr(item, "model_dump") else dict(item)


def openai_tools(tools):
    """Anthropic araç tanımlarını ({name, description, input_schema}) Responses API'nin function
    araçlarına çevirir. strict kapalı: şemalarımızda isteğe bağlı alanlar var."""
    return [
        {"type": "function", "name": t["name"], "description": t.get("description", ""),
         "parameters": t.get("input_schema") or {"type": "object", "properties": {}}}
        for t in tools
    ]


# "Akıl yürütme" (reasoning) ayarını destekleyen OpenAI modelleri: gpt-5 ve sonrası, o1/o3/o4...
# Diğerlerine (ör. gpt-4o-mini, gpt-4.1) bu ayar ve şifreli akıl yürütme içeriği hiç gönderilmez,
# yoksa API isteği reddeder.
_OPENAI_REASONING_MODEL = re.compile(r"^(gpt-(5|6|7|8|9)|o\d)", re.IGNORECASE)


def openai_supports_reasoning(model):
    return bool(_OPENAI_REASONING_MODEL.match(model or ""))


class OpenAISession:
    """OpenAI Responses API. store=False: inceleme verisi OpenAI tarafında saklanmasın; bu yüzden
    akıl yürütme öğeleri şifreli içerikleriyle (include) bir sonraki tura elle geri verilir."""

    def __init__(self, client, model, system, tools, messages, max_tokens=1024, effort="low"):
        self.client, self.model, self.system = client, model, system
        self.tools = openai_tools(tools)
        self.input = [{"role": m["role"], "content": m["content"]} for m in messages]
        # Akıl yürüten modellerde düşünme jetonları da bu sınırdan yer; 1024 yetmez.
        self.max_tokens = max(max_tokens, settings.AI_OPENAI_MAX_OUTPUT_TOKENS)
        self.effort = effort
        self.usage = {"input": 0, "output": 0}

    def _kwargs(self):
        kwargs = dict(model=self.model, instructions=self.system, input=self.input,
                      max_output_tokens=self.max_tokens, store=False)
        if openai_supports_reasoning(self.model):
            kwargs["include"] = ["reasoning.encrypted_content"]
            kwargs["reasoning"] = {"effort": self.effort}
        if self.tools:
            kwargs["tools"] = self.tools
        return kwargs

    def step(self):
        return self._finish(self.client.responses.create(**self._kwargs()))

    def iter_step(self):
        """Akışlı tur: ("delta", metin) parçaları, sonunda ("turn", Turn)."""
        response = None
        for event in self.client.responses.create(stream=True, **self._kwargs()):
            kind = getattr(event, "type", "")
            if kind == "response.output_text.delta":
                yield "delta", event.delta
            elif kind in ("response.completed", "response.incomplete"):
                response = event.response
            elif kind in ("response.failed", "error"):
                err = getattr(getattr(event, "response", None), "error", None) or getattr(event, "message", "")
                raise RuntimeError(f"OpenAI yanıtı başarısız: {err}")
        if response is None:
            raise RuntimeError("OpenAI akışı tamamlanmadan bitti")
        yield "turn", self._finish(response)

    def _finish(self, response):
        add_usage(self.usage, response)
        text, calls = "", []
        new_items = []
        for item in response.output or []:
            new_items.append(_dump(item))
            if item.type == "message":
                text += "".join(getattr(part, "text", "") for part in item.content
                                if getattr(part, "type", "") == "output_text")
            elif item.type == "function_call":
                try:
                    args = json.loads(item.arguments or "{}")
                except json.JSONDecodeError:
                    args = {}
                calls.append((item.call_id, item.name, args))
        self.input = self.input + new_items
        return Turn(text=text, tool_calls=calls)

    def add_tool_results(self, results):
        self.input = self.input + [
            {"type": "function_call_output", "call_id": call_id, "output": content} for call_id, content in results
        ]


def open_session(route, system, tools, messages, max_tokens=1024, client=None):
    client = client or _client_for(route.provider)
    if route.provider == ANTHROPIC:
        return AnthropicSession(client, route.model, system, tools, messages, max_tokens=max_tokens)
    effort = settings.AI_OPENAI_SMALL_EFFORT if route.tier == SMALL else settings.AI_OPENAI_LARGE_EFFORT
    return OpenAISession(client, route.model, system, tools, messages, max_tokens=max_tokens, effort=effort)
