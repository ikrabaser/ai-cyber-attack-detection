import os
from pathlib import Path

from django.core.exceptions import ImproperlyConfigured

BASE_DIR = Path(__file__).resolve().parent.parent


def env(name, default=None):
    return os.environ.get(name, default)


def env_bool(name, default=False):
    return str(env(name, default)).strip().lower() in {"1", "true", "yes", "on"}


def env_list(name, default=""):
    return [x.strip() for x in str(env(name, default)).split(",") if x.strip()]


# --- Temel Django ---------------------------------------------------------

DEBUG = env_bool("DJANGO_DEBUG", False)
SECRET_KEY = env("DJANGO_SECRET_KEY", "")
if not SECRET_KEY:
    if DEBUG:
        SECRET_KEY = "dev-only-insecure-key"
    else:
        raise ImproperlyConfigured("DJANGO_SECRET_KEY tanımlı olmalı.")

# Örnek/zayıf sırlar DEBUG kapalıyken başlangıç hatasıdır, DEBUG açıkken uyarı (core.checks). DEBUG'dan ayrı tutulur:
# Django test çalıştırıcısı testlerde DEBUG'ı kendisi kapatır ve bu, geliştirme .env'ini testte hataya çevirmemeli.
SECRETS_STRICT = not DEBUG

ALLOWED_HOSTS = env_list("DJANGO_ALLOWED_HOSTS", "localhost,127.0.0.1,backend")
CSRF_TRUSTED_ORIGINS = env_list("DJANGO_CSRF_TRUSTED_ORIGINS", "")

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    # Procrastinate, görev tanımlarını bulan uygulamalardan ÖNCE gelmeli.
    "procrastinate.contrib.django",
    "core",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    # SessionMiddleware'den SONRA, CommonMiddleware'den ÖNCE olmalı (Django'nun kendi sırası):
    # dil, oturum/çerezdeki tercihten okunur; CommonMiddleware URL'leri bu dile göre çözer.
    "django.middleware.locale.LocaleMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    # İki adımlı doğrulama zorunlu ama açılmamışsa yalnızca Hesap güvenliği sayfasına izin verir.
    "core.middleware.TwoFactorRequiredMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "config.urls"
WSGI_APPLICATION = "config.wsgi.application"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
                # LANGUAGE_CODE / LANGUAGES şablonlarda kullanılabilsin diye (dil seçici, <html lang>).
                "django.template.context_processors.i18n",
            ],
        },
    },
]

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": env("POSTGRES_DB", "ids"),
        "USER": env("POSTGRES_USER", "ids"),
        "PASSWORD": env("POSTGRES_PASSWORD", ""),
        "HOST": env("POSTGRES_HOST", "localhost"),
        "PORT": env("POSTGRES_PORT", "5432"),
    }
}

# Şifre kuralları: davetle hesap açarken ve şifre değiştirirken uygulanır (bir güvenlik paneli için
# 8 karakter az: en az 12). Kullanıcı adına/e-postaya benzeyen ve yalnızca rakamdan oluşan şifreler reddedilir.
AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {
        "NAME": "django.contrib.auth.password_validation.MinimumLengthValidator",
        "OPTIONS": {"min_length": 12},
    },
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]

# Panel girişi deneme sınırı (bkz. core/login_throttle.py): pencere içinde bu kadar başarısız denemeden
# sonra hesap adı (ya da IP) LOGIN_LOCKOUT_SECONDS boyunca kilitlenir.
LOGIN_MAX_FAILURES = int(env("LOGIN_MAX_FAILURES", "5"))
LOGIN_MAX_FAILURES_PER_IP = int(env("LOGIN_MAX_FAILURES_PER_IP", "30"))
LOGIN_LOCKOUT_SECONDS = int(env("LOGIN_LOCKOUT_SECONDS", "900"))

# Tanıtım sayfası (/). Demo ve proje sunumu için açık. Bir şirkete kurulumda kapatılması önerilir:
# kapalıyken / doğrudan /login/'e yönlenir, giriş adresine ulaşan biri ürünün iç yapısını
# (modeller, roller, güvenlik kuralları) anlatan sayfayı görmez.
SITE_LANDING_ENABLED = env_bool("SITE_LANDING_ENABLED", True)

# Davet bağlantısının geçerlilik süresi (saat). Bağlantı tek kullanımlıktır (bkz. core/invitations.py).
INVITE_TTL_HOURS = int(env("INVITE_TTL_HOURS", "72"))

# Şifremi unuttum (bkz. core/password_reset.py): bağlantı bu kadar saniye geçerli (Django ayarı) ve
# saatte en fazla bu kadar istek (aynı e-posta / aynı IP). Sınır aşılınca yanıt aynı, e-posta gitmez.
PASSWORD_RESET_TIMEOUT = int(env("PASSWORD_RESET_TIMEOUT", "3600"))
PASSWORD_RESET_MAX_PER_EMAIL = int(env("PASSWORD_RESET_MAX_PER_EMAIL", "3"))
PASSWORD_RESET_MAX_PER_IP = int(env("PASSWORD_RESET_MAX_PER_IP", "10"))

# İki adımlı doğrulama (bkz. core/two_factor.py): bu rollerde zorunlu. Rol adları core/rbac.py'deki
# gibi (Viewer, Analyst, Responder, Security Engineer, Administrator), virgülle ayrılır. Boşsa kimseye
# zorunlu değildir, isteyen açar.
TWO_FACTOR_REQUIRED_ROLES = env_list("TWO_FACTOR_REQUIRED_ROLES", "")

LANGUAGE_CODE = "tr"
LANGUAGES = [
    ("tr", "Türkçe"),
    ("en", "English"),
]
LOCALE_PATHS = [BASE_DIR / "locale"]
TIME_ZONE = "Europe/Istanbul"
USE_I18N = True
USE_TZ = True

STATIC_URL = "static/"
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "handlers": {"console": {"class": "logging.StreamHandler"}},
    "root": {"handlers": ["console"], "level": env("LOG_LEVEL", "INFO")},
}

# --- Gerçek zamanlı katman (Centrifugo) -----------------------------------

# Backend -> Centrifugo yayını (sunucu API'si)
RT_API_URL = env("RT_API_URL", "http://centrifugo:8000/api")
RT_API_KEY = env("RT_API_KEY", "")
# Centrifugo -> backend proxy isteklerinde doğrulanan ortak sır.
# Boşsa proxy uç noktaları her isteği reddeder (güvenli varsayılan).
RT_PROXY_SECRET = env("RT_PROXY_SECRET", "")

# Tarayıcı -> Centrifugo (panel). RT_WS_URL boşsa panel, sayfanın açıldığı ana makine
# adı + RT_PUBLIC_PORT ile adresi kendisi türetir (çerezin gitmesi için aynı ana makine).
# Panel bağlantısının oturum ömrü (sn). Centrifugo süre dolmadan refresh proxy'yi çağırır;
# oturum iptal edilmişse bağlantı en geç bu sürede kapanır.
RT_SESSION_TTL_SECONDS = int(env("RT_SESSION_TTL_SECONDS", "300"))
RT_WS_URL = env("RT_WS_URL", "")
RT_PUBLIC_PORT = env("RT_PUBLIC_PORT", "8001")

# --- Sensör girişi --------------------------------------------------------

# POST /api/events/ için Bearer token. Boşsa uç nokta her isteği reddeder.
SENSOR_API_TOKEN = env("SENSOR_API_TOKEN", "")

# --- Risk eşikleri --------------------------------------------------------

RISK_LOW_THRESHOLD = float(env("RISK_LOW_THRESHOLD", "0.5"))  # altı: olay üretilmez
RISK_MEDIUM_THRESHOLD = float(env("RISK_MEDIUM_THRESHOLD", "0.7"))
RISK_HIGH_THRESHOLD = float(env("RISK_HIGH_THRESHOLD", "0.9"))
if not (0 <= RISK_LOW_THRESHOLD <= RISK_MEDIUM_THRESHOLD <= RISK_HIGH_THRESHOLD <= 1):
    raise ImproperlyConfigured("Risk eşikleri 0 <= düşük <= orta <= yüksek <= 1 olmalı.")

# --- Incident (olay yönetimi) ---------------------------------------------

# Aynı IP'den bu kadar süre olay gelmezse açık incident otomatik kapanır (çözüldü).
INCIDENT_IDLE_SECONDS = int(env("INCIDENT_IDLE_SECONDS", "900"))
if INCIDENT_IDLE_SECONDS < 60:
    raise ImproperlyConfigured("INCIDENT_IDLE_SECONDS en az 60 olmalı.")

# İki incident, aynı hedefe bu kadar saniye içinde değiyorsa "muhtemelen ilişkili" sayılır
# (bkz. core/correlation.py). Salt bilgilendirici bir sinyaldir, hiçbir karar almaz.
CORRELATION_WINDOW_SECONDS = int(env("CORRELATION_WINDOW_SECONDS", "900"))
if CORRELATION_WINDOW_SECONDS < 60:
    raise ImproperlyConfigured("CORRELATION_WINDOW_SECONDS en az 60 olmalı.")

# --- Müdahale politikası --------------------------------------------------

PROTECTED_IPS = env_list("PROTECTED_IPS", "")
PROTECTED_HOSTS = env_list("PROTECTED_HOSTS", "")
# Statik, çevrimdışı "bilinen kötü IP" listesi; yalnızca onay kartında ipucu gösterir (bkz. core/threat_intel.py).
THREAT_INTEL_BAD_IPS = env_list("THREAT_INTEL_BAD_IPS", "")

# Başlangıç kademesi. Yönetici panelden değiştirebilir (veritabanına yazılır ve bunun üstüne geçer;
# bkz. core/remediation_mode.py). AUTO_REMEDIATION_PANEL_MAX panelden seçilebilecek EN YÜKSEK kademedir:
# bir şirket "enforce"un yalnızca sunucu ayarıyla açılmasını istiyorsa bunu dry_run ya da advise yapar.
AUTO_REMEDIATION_MODE = env("AUTO_REMEDIATION_MODE", "advise")
AUTO_REMEDIATION_PANEL_MAX = env("AUTO_REMEDIATION_PANEL_MAX", "enforce")
for _name, _value in (("AUTO_REMEDIATION_MODE", AUTO_REMEDIATION_MODE),
                      ("AUTO_REMEDIATION_PANEL_MAX", AUTO_REMEDIATION_PANEL_MAX)):
    if _value not in {"advise", "dry_run", "enforce"}:
        raise ImproperlyConfigured(f"{_name}: advise | dry_run | enforce olmalı.")

AUTO_BLOCK_TTL_SECONDS = int(env("AUTO_BLOCK_TTL_SECONDS", "600"))
MAX_AUTO_BLOCK_TTL_SECONDS = int(env("MAX_AUTO_BLOCK_TTL_SECONDS", "3600"))
APPROVAL_TTL_SECONDS = int(env("APPROVAL_TTL_SECONDS", "1800"))

# config_fix eylemi için serbest komut yok; yalnızca önceden tanımlı düzeltmeler.
ALLOWED_CONFIG_FIXES = env_list("ALLOWED_CONFIG_FIXES", "ssh_disable_password_auth")

# Takılabilir parçalar (nokta ile ayrılmış sınıf yolu)
FIREWALL_BACKEND = env("FIREWALL_BACKEND", "core.firewall.LogOnlyBackend")
AGENT_BACKEND = env("AGENT_BACKEND", "core.agent.RuleAgent")

# --- Gerçek güvenlik duvarı arka ucu (core.firewall.RealFirewallBackend) --
# FIREWALL_BACKEND bu sınıfa ayarlıyken kullanılır; dar yetkili firewall_executor servisine
# (bkz. firewall_executor/README.md) HTTP ile komut gönderir. Varsayılan LogOnlyBackend bunlara
# ihtiyaç duymaz.
FIREWALL_EXECUTOR_URL = env("FIREWALL_EXECUTOR_URL", "http://firewall-executor:8181")
FIREWALL_EXECUTOR_TOKEN = env("FIREWALL_EXECUTOR_TOKEN", "")

# --- Claude ajanı (olay inceleme) ------------------------------------------
# AGENT_BACKEND=core.agent.ClaudeAgent iken kullanılır; RuleAgent (varsayılan) bunlara ihtiyaç duymaz.
ANTHROPIC_API_KEY = env("ANTHROPIC_API_KEY", "")
AGENT_MODEL = env("AGENT_MODEL", "claude-sonnet-5-6")

# --- Yapay zekâ: iki sağlayıcı, küçük/büyük iş yönlendirmesi (bkz. core/llm.py) -------------
# Küçük işler (kısa sohbet soruları, düşük/orta riskli olayların incelenmesi) ve büyük işler
# (müdahale modu, ayrıntılı analiz, yüksek/kritik riskli olaylar) ayrı sağlayıcı/modele gider.
# Bir sağlayıcının anahtarı yoksa o işler diğerine düşer.
OPENAI_API_KEY = env("OPENAI_API_KEY", "")
AI_SMALL_PROVIDER = env("AI_SMALL_PROVIDER", "openai")      # openai | anthropic
AI_LARGE_PROVIDER = env("AI_LARGE_PROVIDER", "anthropic")   # openai | anthropic
AI_SMALL_MODEL = env("AI_SMALL_MODEL", "")                  # boş: sağlayıcının küçük modeli
AI_LARGE_MODEL = env("AI_LARGE_MODEL", "")                  # boş: sağlayıcının büyük modeli
AI_ANTHROPIC_SMALL_MODEL = env("AI_ANTHROPIC_SMALL_MODEL", "claude-haiku-5-5")
AI_OPENAI_SMALL_MODEL = env("AI_OPENAI_SMALL_MODEL", "gpt-6-luna")
AI_OPENAI_LARGE_MODEL = env("AI_OPENAI_LARGE_MODEL", "gpt-6.2-sol")
AI_OPENAI_SMALL_EFFORT = env("AI_OPENAI_SMALL_EFFORT", "low")
AI_OPENAI_LARGE_EFFORT = env("AI_OPENAI_LARGE_EFFORT", "medium")
AI_OPENAI_MAX_OUTPUT_TOKENS = int(env("AI_OPENAI_MAX_OUTPUT_TOKENS", "4096"))
# Paneldeki model listesinde gösterilecek modeller (virgülle). Yukarıdaki küçük/büyük modeller
# listede yoksa kendiliğinden eklenir. Panelden yalnızca bu listedekiler seçilebilir.
AI_ANTHROPIC_MODELS = env_list("AI_ANTHROPIC_MODELS", "claude-haiku-5-5,claude-sonnet-5-6,claude-opus-5-6")
AI_OPENAI_MODELS = env_list("AI_OPENAI_MODELS", "gpt-6-luna,gpt-6.2-sol")

# --- Bildirim (e-posta) ---------------------------------------------------

# NOTIFY_EMAIL_TO boşsa bildirim kapalıdır. EMAIL_HOST boşsa e-posta gönderilmez, konsola yazılır.
# Gmail için: EMAIL_HOST=smtp.gmail.com, EMAIL_PORT=587, EMAIL_USE_TLS=true ve EMAIL_HOST_PASSWORD
# olarak hesabın "uygulama parolası" (normal şifre çalışmaz).
EMAIL_HOST = env("EMAIL_HOST", "")
EMAIL_PORT = int(env("EMAIL_PORT", "587"))
EMAIL_HOST_USER = env("EMAIL_HOST_USER", "")
EMAIL_HOST_PASSWORD = env("EMAIL_HOST_PASSWORD", "")
EMAIL_USE_TLS = env_bool("EMAIL_USE_TLS", True)
EMAIL_TIMEOUT = int(env("EMAIL_TIMEOUT", "10"))  # sn; SMTP takılırsa worker'ı bekletmesin
EMAIL_BACKEND = (
    "django.core.mail.backends.smtp.EmailBackend"
    if EMAIL_HOST
    else "django.core.mail.backends.console.EmailBackend"
)
NOTIFY_EMAIL_TO = env_list("NOTIFY_EMAIL_TO", "")
NOTIFY_EMAIL_FROM = env("NOTIFY_EMAIL_FROM", "") or EMAIL_HOST_USER or "ids@localhost"
# Korumalı hedef reddi aynı hedef için bu süre içinde tekrar e-posta üretmez (sensör her pencerede olay üretir).
NOTIFY_REFUSED_COOLDOWN_SECONDS = int(env("NOTIFY_REFUSED_COOLDOWN_SECONDS", "900"))
# E-postadaki panel bağlantısı için. Dışarıdan erişim kullanıyorsan (ör. tünel) onu yaz.
PANEL_BASE_URL = env("PANEL_BASE_URL", "http://localhost:8000")
