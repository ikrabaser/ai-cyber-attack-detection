<div align="right">
  <a href="README.md" title="English"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/brand/pill-en-active-dark.svg"><img src="docs/brand/pill-en-active-light.svg" alt="English" height="30"></picture></a> <a href="README.tr.md" title="Türkçe"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/brand/pill-tr-idle-dark.svg"><img src="docs/brand/pill-tr-idle-light.svg" alt="Türkçe" height="30"></picture></a>
</div>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/cyberguard-logo-dark.svg">
  <img src="docs/brand/cyberguard-logo-light.svg" alt="CyberGuard" width="280">
</picture>

# AI-Supported Cyber Attack Detection and Response System

Graduation project core: live traffic monitoring, a model-based risk score, an incident queue,
agent-driven investigation, **staged and reversible** response, and a real-time panel.
Attack tests are only ever run **on an isolated lab network of our own**.

## A real attack, start to finish

An SSH brute-force run against a lab host, from the first scan to the block taking effect and being rolled back — detection, the agent's proposal and a person's approval included. At most 98 seconds from the attack's start to the target no longer answering the attacker.

![A real attack from start to finish, as an animation](docs/screenshots/real-attack-en.gif)

## Screenshots

Every screen in light and dark themes; the interface switches between Turkish and English.

| Screen | Light | Dark |
| --- | --- | --- |
| **Landing** — the public page introducing the product | ![Landing, light](docs/screenshots/landing-en-light.webp) | ![Landing, dark](docs/screenshots/landing-en-dark.webp) |
| **Sign in** — invite-based accounts, optional two-step verification | ![Sign in, light](docs/screenshots/login-en-light.webp) | ![Sign in, dark](docs/screenshots/login-en-dark.webp) |
| **Live view** — real-time event stream, local network diagram, pending decisions | ![Live view, light](docs/screenshots/live-en-light.webp) | ![Live view, dark](docs/screenshots/live-en-dark.webp) |
| **CyberFocus AI** — reads the panel's live data; in Response mode it proposes actions, each waiting for approval | ![CyberFocus AI, light](docs/screenshots/cyberfocus-en-light.webp) | ![CyberFocus AI, dark](docs/screenshots/cyberfocus-en-dark.webp) |
| **Incident detail** — triage, the MITRE ATT&CK lifecycle, analyst notes | ![Incident, light](docs/screenshots/incident-en-light.webp) | ![Incident, dark](docs/screenshots/incident-en-dark.webp) |
| **Analytics** — response times (detection / proposal / decision) and traffic charts | ![Analytics, light](docs/screenshots/analytics-en-light.webp) | ![Analytics, dark](docs/screenshots/analytics-en-dark.webp) |
| **Model evaluation** — XGBoost compared with rule-based detection | ![Model evaluation, light](docs/screenshots/ml-en-light.webp) | ![Model evaluation, dark](docs/screenshots/ml-en-dark.webp) |
| **Asset management** — device inventory, criticality, live CVEs from CISA KEV/EPSS | ![Asset management, light](docs/screenshots/assets-en-light.webp) | ![Asset management, dark](docs/screenshots/assets-en-dark.webp) |
| **Attack replay** — replaying recorded lab traffic from the panel | ![Attack replay, light](docs/screenshots/tools-en-light.webp) | ![Attack replay, dark](docs/screenshots/tools-en-dark.webp) |

> The IPs in these screenshots come from ranges reserved for documentation (`198.51.100.0/24`, `203.0.113.0/24`), and the data from isolated lab runs.

## Network simulator (what-if)

Before a response is put into effect, the Scenario Lab computes its impact on the network topology — **without changing anything**: what breaks if a device is isolated, how far an attacker could spread, what a firewall change opens or closes. It reports an operational-risk score and a security benefit side by side. The run below is in sandbox mode, on sample data.

![The what-if network simulator running a scenario](docs/screenshots/scenario-lab-en.gif)

> GitHub can't run live code in a README, so this is a recording. The simulator itself is interactive in the panel.

## The product page

A public page introduces the product. A few of its sections:

**From detection to decision, in four steps**

![The four steps: observe, score, investigate, decide](docs/screenshots/how-en.webp)

**The agent proposes, you decide**

![The agent proposes an action and a person approves it](docs/screenshots/decision-en.webp)

**The code sets the rules, not the agent**

![The security model: source-only blocks, RBAC, audit log, prompt-injection guardrails](docs/screenshots/security-en.webp)

## Architecture

```
[Attacker VM] ──test attack──▶ [Target VM] ──mirrored traffic──▶ [Sensor VM: Zeek]
                                                                    │ conn.log
                                                                    ▼
                                        [Feature extraction + models: XGBoost + Autoencoder (+ LSTM)]
                                                                    │ risk score >= threshold
                                                                    ▼  POST /api/events/
┌────────────────────────────── backend (Django) ──────────────────────────────┐
│ ingest ─▶ Event + audit record ─▶ Procrastinate task (Postgres queue)         │
│                                          │                                    │
│                              worker: agent.investigate(event)                 │
│                                          │ propose_action                     │
│                              core.actions (policy layer)                      │
│        protected IP · staging · TTL · approval · rollback · audit record     │
└───────────────┬───────────────────────────────────────────────▲───────────────┘
                │ publish (HTTP API, X-API-Key)                 │ proxy: connect/refresh/
                ▼                                               │ subscribe/rpc (shared secret)
          [Centrifugo] ◀──────── WebSocket ────────▶ [Panel (role-based session, cookie)]
```

## Technology

| Layer | Choice |
|---|---|
| Traffic visibility | Zeek (`conn.log`) |
| Models | XGBoost (known attacks) + Autoencoder (deviation from normal / anomaly) + LSTM (most recent) |
| Backend | Django 6.1.3 (security-patched release, `requirements.txt` pins `>=6.1.3,<6.2`), PostgreSQL 17 |
| Queue | Procrastinate (on Postgres, Django integration) |
| Real-time | Centrifugo v6, **proxy-based authentication** (no JWT) |
| Agent | `core/agent.py` interface; the default `AGENT_BACKEND` is still `RuleAgent`, but `core.agent.ClaudeAgent` (Anthropic SDK, tool calling) can now be selected via an environment variable |
| Running it | Docker Compose |

## Security rules (in code, out of the agent's reach)

- **Protected IP/host list** (`PROTECTED_IPS`, `PROTECTED_HOSTS`): checked both when an action is proposed
  and when it is applied; an IP that cannot be parsed is treated as protected, and rejected attempts are
  written to the audit record. At startup `manage.py check` treats an invalid entry as an error; at the
  `dry_run`/`enforce` stage an empty list raises a warning (an error when DEBUG is off).
- **Block target = the event's source IP:** `block_ip` can only ever be proposed against the event's
  `source_ip`. Any other address (an IP embedded in log text, a neighbor behind NAT) is rejected without
  creating an action record, and this is written to the audit record.
- **Staging** (`AUTO_REMEDIATION_MODE`): `advise` (everything waits for approval) → `dry_run` → `enforce`.
  Host isolation and configuration fixes require human approval at every stage. The stage starts from
  `.env`; the Administrator role can change it from the "Mode" button in the panel
  (`core/remediation_mode.py`): the choice is stored in the database and overrides `.env`, and who changed
  it, from what to what and why goes to the audit log. Switching to `enforce` asks for the password again
  (wrong passwords count towards the sign-in limit) and is impossible while `PROTECTED_IPS` is empty.
  `AUTO_REMEDIATION_PANEL_MAX` caps the highest stage the panel can pick (e.g. with `dry_run`, `enforce` can
  only be turned on in the server settings). Other roles only see the explanation when they click the
  button. Tests: `core/tests_remediation_mode.py`.
- **Reversibility:** every IP block carries a TTL; once it expires, `expire_actions` (once a minute) removes
  it. Actions awaiting approval lapse after `APPROVAL_TTL_SECONDS`. There is a manual rollback RPC.
- **The approval decision never comes from the agent:** Centrifugo RPC → an authenticated user whose role
  allows that decision (`core.decide_action` for actions, `core.triage_incident` for incidents; see the role
  table below).
- **Role-based access control (RBAC, `core/rbac.py`):** the panel is no longer opened by `is_staff` but by
  roles; `is_staff` keeps only its Django meaning (being able to enter /admin/). The five roles are adapted
  from SOC personas (Tier-1 analyst, Tier-2 responder, security engineer):

  | Role | View | Incident decision | Action decision + CyberGuard Response | Inventory/firewall rules | Save scenarios | User management |
  |---|---|---|---|---|---|---|
  | Viewer | ✓ | | | | | |
  | Analyst | ✓ | ✓ | | | ✓ | |
  | Responder | ✓ | ✓ | ✓ | | ✓ | |
  | Security Engineer | ✓ | | | ✓ | ✓ | |
  | Administrator | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |

  The security engineer does not approve actions (separation of duties: whoever writes the rule is not the
  one approving the response). Checks always happen on the server — in the panel endpoints, in Centrifugo RPC,
  and a second time inside `core.actions`/`core.incidents`; hiding unauthorized buttons in the panel is only
  a convenience. Unauthorized write and decision attempts land in the audit log as `permission_denied`. An
  account without a role cannot sign in, and its error message is IDENTICAL to a wrong password's (so the
  account's existence isn't leaked). Staff users that existed before the update are added to the Analyst +
  Responder + Security Engineer roles by the migration so they don't lose their panel access (superusers
  already have every permission). To assign a role, use Groups in the admin panel or
  `docker compose exec backend python manage.py set_role <user> <viewer|analyst|responder|engineer|admin>`
  (`--list` shows current roles; the `admin` role also turns on `is_staff`, the others turn it off).
- **Sign-in attempt limit** (`core/login_throttle.py`): after 5 failed attempts for the same account name
  within 15 minutes, that account name is locked for 15 minutes; 30 failed attempts from the same IP lock
  that IP (`LOGIN_MAX_FAILURES`, `LOGIN_MAX_FAILURES_PER_IP`, `LOGIN_LOCKOUT_SECONDS`). While locked, the
  password isn't checked at all (even a correct one is refused, the response is 429). The lock behaves the
  same whether or not the account exists, and the error messages stay generic, so the account's existence
  doesn't leak. A successful sign-in resets that account's counter. The username is never written to the
  database in plain text (a keyed digest is stored), because a password typed into the username box by
  mistake shouldn't stay in the records. Successful/failed/locked sign-ins land in the audit log
  (`login_succeeded`, `login_failed`, `login_locked`); the account name is written only if it's an existing
  account. `X-Forwarded-For` is not trusted. **Known trade-off:** account lockout lets an attacker
  temporarily lock a specific account; on Docker Desktop every client may appear with the same gateway IP,
  so there the IP limit effectively becomes a global limit. Two-step verification (below, an admin can make it
  required) offsets this. Signing in with an organization account (SSO via OIDC: Microsoft Entra ID, Google,
  Keycloak) is the planned next step; it is not there yet.
  To lift a lock before it expires, delete the rows under Admin → Failed logins.
- **Product page and sign-in are separate pages:** `/` is the product page, `/login/` holds only the
  sign-in form. There is no self sign-up: letting anyone create an account on a security console would be
  a hole, so the administrator creates accounts and roles. For a company install, setting
  `SITE_LANDING_ENABLED=false` in `.env` is recommended: `/` then goes straight to `/login/`, and someone who
  reaches the sign-in address does not see the page describing the models, roles and security rules (test:
  `LandingAndSignInSplitTests`). Both pages share one template (`website/base.html`) and stylesheet
  (`website/site.css`).
- **Accounts by invitation** (`core/invitations.py`, `/invite/<token>/`): an administrator (Administrator
  role) picks an email and a role under Admin → Invitations → Add, or runs
  `docker compose exec backend python manage.py invite ayse@company.com analyst`. This creates a single-use
  link, valid for 72 hours by default (`INVITE_TTL_HOURS`); if `EMAIL_HOST` is set it is emailed, otherwise
  it is shown to the administrator once to pass on by hand. The person opens the link and chooses their own
  username and password, and the account is created with that role; the administrator never sees the
  password. Only a SHA-256 hash of the token is stored. Wrong, expired, used and revoked links all get the
  same response; acceptance runs under a database lock (a link can't be used twice); the page is served
  with `Referrer-Policy: same-origin` (the token never leaves in a Referer to other sites; `no-referrer`
  made the browser send `Origin: null` and the CSRF check refused the form). Invitations are revoked, not
  deleted (Admin action "Revoke selected pending invitations" or `invite --revoke <email>`); creation,
  acceptance and revocation are audited. Password rules: at least 12 characters, not all digits, not
  similar to the username or email, not a commonly used password (`AUTH_PASSWORD_VALIDATORS`). Tests:
  `core/tests_invitations.py`.
- **Forgot password** (`core/password_reset.py`, `/password-reset/`): the link on the sign-in page asks
  for an email address; the answer is the SAME whether or not an account exists ("if an account uses this
  address, a link will arrive"). The email is sent from a background task (`send_password_reset_email`,
  `mail` queue), not inside the request: the response does the same work either way, so its timing doesn't
  reveal whether the account exists. The link uses Django's token (not stored; it stops working once the
  password changes or the user signs in; `PASSWORD_RESET_TIMEOUT`, 1 hour by default) and takes its address
  from `PANEL_BASE_URL`, not the Host header (a forged Host header can't put a link to an attacker's site
  into the email). Rate limits: 3 per hour for the same email, 10 per hour from the same IP
  (`PASSWORD_RESET_MAX_PER_EMAIL`, `PASSWORD_RESET_MAX_PER_IP`); over the limit the answer is still the
  same, only no email goes out. The email address is not stored in plain text (HMAC) and is not written to
  the audit log. Changing the password lifts that account's sign-in lock and ends sessions on other
  devices. Without `EMAIL_HOST`, the page points to the administrator, who can run
  `docker compose exec backend python manage.py password_reset_link <user>` to create a single-use link to
  pass on. Tests: `core/tests_password_reset.py`.
- **Two-step verification** (`core/two_factor.py`, `/account/security/`, `/login/2fa/`): turned on from the
  "Account" link in the panel's top bar; you scan a QR code with an authenticator app on your phone
  (Google/Microsoft Authenticator, 1Password, Bitwarden; TOTP, RFC 6238, 30 s, 6 digits), enter your
  password and the first code, and 10 single-use recovery codes are shown once (only their SHA-256 hashes
  are stored). While it's on, a correct password alone doesn't sign you in; a code is asked for within 5
  minutes. Wrong codes count towards the sign-in limit (the same lock); an accepted code can't be used again
  (against replay). Codes are computed with the standard library; the QR code is drawn on the server as SVG
  with `segno` (no outside service). As in common implementations such as django-otp, the secret key sits
  in the database in plain form (the server has to read it to check codes). With
  `TWO_FACTOR_REQUIRED_ROLES=Administrator`, someone in that role can only use the Account security page
  until they turn it on. For a user who lost both phone and codes, an administrator deletes the record under
  Admin → Two-step verification or runs `docker compose exec backend python manage.py two_factor_reset
  <user>`. The same page also changes the password and signs out (there is a "Sign out" in the panel's top
  bar too). **Django's own `/admin/login/` form is closed:** it signed in right after the password, skipping
  the sign-in limit and two-step verification; admin sign-in now goes through `/login/?next=/admin/` (the
  return address can only be `/panel/` or `/admin/`). Tests: `core/tests_two_factor.py`.
- **Sign-in page (`/login/`):** the error message is tied to the fields (`aria-describedby`/`aria-invalid`),
  a Caps Lock warning, a loading state that prevents double submission, click targets of at least 24 px
  (WCAG 2.2), and a fused (two-row) floating-label form. The light/dark theme button uses the same setting
  as the panel (`soc-theme` in `localStorage`), so the chosen theme carries into the panel; the language
  carries over through Django's language cookie (test: `LoginCarriesPreferencesTests`).
- **Product page (`/`):** a centered headline and a "Sign in" button; below it a panel tour on a CSS-drawn
  laptop screen (Live view, Response center, Model evaluation; picked with boxed tabs that have icons; it
  moves on every 6 s, waits while the pointer is over the screen, stops advancing once a tab is clicked, can
  be paused and resumed with a play/pause button, and does not start by itself with reduced motion);
  scrolling down, four summary cards (time to detect, models, roles, block time read from settings), how it
  works in four steps, human approval with a sample approval card, platform capabilities, the security model
  and a roles table. The tour images change with language and theme (3 views × 2 languages × 2 themes =
  12 files).
- **Shared look:** sizes are tuned to values taken from Apple's site (17 px body, slightly negative letter
  spacing, a 44 px translucent top bar, pill buttons). The font (Inter, SIL OFL licensed,
  `core/website_assets/INTER-LICENSE.txt`) and the images are served not from an outside CDN but from
  `core/website_assets/`, through the allow-listed `/site/<name>` endpoint (CSP: `font-src 'self'`,
  `img-src 'self'`). **Because the product page is public, the images (`panel-<view>-<lang>-<theme>.webp`)
  are not real lab data but panel screens captured with synthetic events that use only documentation IP
  ranges (203.0.113.0/24, 198.51.100.0/24, 192.0.2.0/24).**
- **Prompt injection:** `Event.features` and `summary` may be under attacker control and must be handed to
  the agent as data. There is no free-form command execution; `config_fix` only accepts allow-listed fixes.
- Proxy endpoints require a shared secret; if the secret isn't set, all of them are closed. Sensor ingestion
  requires a Bearer token.
- **Known-bad-IP hint** (`THREAT_INTEL_BAD_IPS`): a static, offline list; a match adds an extra warning line
  on the approval card and a badge in the incident list, but it never blocks or auto-approves any action
  (the decision still goes through the policy layer). To convert a manually collected IP/CIDR list into this
  format:
  `docker compose exec backend python manage.py normalize_threat_intel_ips "1.2.3.4, 5.6.7.0/24"`
  (or call it with no arguments and paste via stdin). It filters out invalid entries as warnings, removes
  duplicates, preserves order, and prints a ready-to-paste `THREAT_INTEL_BAD_IPS=...` line for `.env`; it
  never writes to any file itself.
- **Live threat-intel feed** (`core/threat_feeds.py`): CISA KEV (actively exploited CVEs), FIRST.org EPSS
  (exploitation probability only for CVEs already in KEV — not the whole EPSS catalog), and abuse.ch Feodo
  Tracker (botnet C2 IPs) are pulled once a day and written to the database (procrastinate periodic task
  `tasks.refresh_threat_intel_feeds`, `03:17 UTC`; to run it manually use
  `docker compose exec backend python manage.py refresh_threat_intel`). Each source's parser (`parse_kev`,
  `parse_epss`, `parse_feodo_csv`) is a pure function separate from the network call; the tests never reach
  the real network, they run against fixed (fixture) text. IPs from Feodo Tracker are automatically added to
  `is_known_bad_ip` (alongside the manually entered static list); for KEV/EPSS a read-only
  `agent_tools.lookup_cve(cve_id)` tool was added for the agent. On the live alert path (sensor → event →
  agent) there is no call at all to this module or to any external network; only the daily task reaches out.
- **MITRE ATT&CK label** (`core/attck.py`): looks up a static technique ID from the attack type
  (`port_scan` → T1046, `brute_force` → T1110); shown in parentheses next to the attack type in the panel
  (including the incident list). Informational only; the first small piece of the correlation layer.
  **Step 16:** this mapping already reached the agent (both ClaudeAgent and the CyberGuard copilot, which
  share the same tools) via `realtime.event_payload`/`incident_payload` through `agent_tools.get_event`/
  `get_incident`/`get_open_incidents`/`search_incident_history` — what was missing was the very first
  `<event_data>` block ClaudeAgent sees when it BEGINS investigating an event (`agent.py:_event_data_block`,
  which builds its own payload separately), and the `top_attack_types` summary in the `get_security_report`
  tool: neither carried the mapping, which created an inconsistency. `attck_for(...)` was added to both;
  a short addition was also made to the summary text of `RuleAgent` (the rule-based fallback used if the LLM
  fails), so that for known types it now reads something like "suspected port_scan (T1046)...". This does
  not change behavior or decisions — it only lets the agent see, in its own reasoning, the same information
  already shown to the human analyst.

## Running it

```bash
cp .env.example .env          # change every "change-me" value
docker compose up --build
docker compose exec backend python manage.py createsuperuser   # superuser = every role
docker compose exec backend python manage.py invite ayse@company.com analyst   # create an account by invitation
docker compose exec backend python manage.py set_role ayse analyst   # change an existing account's role
```

- **Live panel:** http://localhost:8000/panel/ (users with a panel role; sign in at http://localhost:8000/login/)
- Django admin: http://localhost:8000/admin/ (events, actions, **audit record**)
- Centrifugo: ws://localhost:8001/connection/websocket (the panel must connect via `localhost:8000`,
  the cookie is shared on the same host; `allowed_origins` is in `centrifugo/config.json`)
- The ports are open to this computer only by default (`BIND_ADDRESS=127.0.0.1`); to open the panel from another
  device on the same network set `BIND_ADDRESS=0.0.0.0` in `.env` (then anyone on that network reaches the login page).
- `.env.example` turns on event investigation by the AI agent (`AGENT_BACKEND=core.agent.ClaudeAgent`); without any
  API key the agent can't be built and investigation continues with the rule-based RuleAgent (a warning is logged).
- The panel's "Live feed" shows only the detection-response pipeline's steps (sensor, queue, agent, policy, action,
  decision, incident, tier change); account events such as logins, 2FA, passwords and chats are not published and
  stay in the audit record (Admin) only.

### Panel

A single page, served from Django. On load it fetches the latest events/actions, and from then on
everything streams live via Centrifugo (no refresh needed).

**Tabs (December 2026):** The top bar holds the brand, connection status, response mode, language,
theme, user, Account and Sign out. Below it are 8 tabs: Live view, Events, Incidents, Responses,
Analytics, Model evaluation, Assets, Tools. There used to be 13; they were folded like this:
  - **Tools:** Scenarios (What-If), Zeek log and Attack replay live here, picked from a small sub-menu.
  - **Analytics:** MITRE ATT&CK coverage sits below the charts; it is no longer a separate tab.
  - **Source detail:** not a tab; it opens when you click an IP. "Back" (or Esc) returns to the tab you
    came from, and that tab stays selected in the tab bar meanwhile.
  - **"All records"** was removed.

The visual language was measured from apple.com's tech specs page (a single hairline, a selected-tab
underline in the text colour, no boxes or pills). The contents of every tab use it too: each section's
name on the left (21 px) and its content on the right, a single hairline between sections, numbers in
an unboxed row, hairline tables, pill buttons with one filled button for the main action, and
apple.com's greys (a black background in the dark theme, white in the light one). All of it lives in the
CSS in `panel.html`; the HTML and JavaScript barely changed, except that the overall numbers at the top
now only appear on the Live view.
The Live view headline states the situation ("3 proposals await your decision.", with "Last event 2
minutes ago · target web-01" under it); it updates as data arrives and every 30 s. The labels inside the map
are in sentence case. In Scenarios the scenario is picked from six cards (a radiogroup you can move through
with the arrow keys) instead of a drop-down.
The theme choice is a small text menu in the top bar (System / Dark / Light). On the panel and the
site pages a "back to top" button appears in the bottom right once you scroll down a screen. The 12
laptop-tour images on the sign-in page were re-shot from this new panel.

**A "real attack" section on the landing page.** Built from the logs of the 24 December 2026 lab
verification (`lab/data/runs.jsonl`, `ssh.log`, `conn.log`): Zeek sees the first connections 0.6 s after
Hydra starts, a second wave comes at 48 s, the block takes effect between 70 and 98 s (sensor → agent
proposal → human approval), none of the 34 connection attempts after 98 s gets a reply, and after the
rollback from the panel at 237 s the target replies again. The section plays once by itself when it comes
into view; a play/pause button, a draggable time slider and clickable steps let you explore it. It follows
the page theme. Each dot is one connection in conn.log. The sensor, agent and approval timestamps live in the database, not in these files,
so the section only says "at most 98 seconds". With reduced motion it does not play by itself and shows
the final state; without JS everything is shown as is. Tests: `core/tests_landing_attack.py`.

**A laptop that settles into place, and a magnifier.** At the top of the landing page the laptop is
slightly tilted and a little smaller; as you scroll it straightens and grows, settling fully in place the
moment its top edge reaches the menu (the whole laptop is on screen then; its width follows the window
height). Only then does the panel tour start counting. The magnifier button in the screen's bottom right
enlarges the area under the pointer or finger 2.5×; while it is on the tour pauses, Esc closes it and the
arrow keys move the lens. The tour images were shot at 2400×1500 for this. Image URLs carry a version made
from their content (`?v=…`, `core/site_pages.asset_version`), so a changed image is never shown from the
7-day browser cache. With reduced motion or without JS the laptop is in place from the start.

**Platform tiles.** The landing page's Platform section is now five tiles laid out like apple.com's home
page: Live view, Human approval, Digital twin, Models (including explainable AI) and MITRE ATT&CK. Each
tile has its own light tint; at the bottom a real crop of the panel (synthetic data, documentation IP
ranges) runs off the tile's edge. Crops exist in two languages × two themes (`/site/tile-*.webp`). The
CyberGuard assistant and threat intelligence sit below in two small tiles. Taking the crops showed the IP
labels overflowing the circles in the panel's digital-twin graph; the IP is now a second line under the
device name.

**A faint network behind the headline, and measured results.** Behind the landing page headline a purely
decorative (aria-hidden) faint network is drawn: sources on the left, targets on the right, dots moving
slowly along the links, and now and then a link briefly turns red. It fades out behind the text and
towards the laptop; with reduced motion a single frame is drawn, and drawing stops while it is off screen.
Before the closing section a "Measured results" row: rules macro F1 0.908 (XGBoost 0.896), 0.02% false
alarms (7 in 29,289 normal windows), 11/11 attack windows caught in the lab, ≤98 s from attack to block
(including human approval). The numbers are written by hand; `core/tests_landing_attack.py` checks them
against `core/ml_report.json`. Tests: `core/tests_panel_nav.py`.

**Language support (TR-EN, Steps 1-15):** built on Django's own i18n infrastructure (`LocaleMiddleware`,
`{% trans %}`, `django.views.i18n.JavaScriptCatalog`). Switched with the TR/EN buttons in the top right,
persisted via a cookie. **There are TWO SEPARATE catalogs**, even though both are served as a single JS
catalog via `/jsi18n/`, they are kept apart at the source:
  - `locale/en/LC_MESSAGES/django.po` — static text from the templates (`{% trans %}`): the title, tab
    names, KPI labels, static card text such as `flow-card`.
  - `locale/en/LC_MESSAGES/djangojs.po` — text used in the panel's JS (`gettext()`/`interpolate()`, STAGE,
    stepText, DETECTED_BY, socTitles, connection-status messages, and the like).
  **Important:** `manage.py makemessages -d django` does NOT scan the `<script>` blocks inside panel.html
  (it only finds `{% trans %}` template tags); for the `gettext()` calls in JS you have to run
  `makemessages -d djangojs -e html` — which, because of how fragile HTML-inside-JS parsing is, can still
  skip some strings (especially multi-line dict literals with commas). In this step some JS strings were
  checked by hand and added to `djangojs.po` manually — when adding new JS text, check both the
  `makemessages` output and the manually added entries. The `gettext()` call MUST be made **directly**
  (not through a wrapper function — `xgettext` only recognizes literal calls like `gettext(...)`/
  `ngettext(...)`, it cannot see inside a helper function you wrote yourself).
  For text containing variables the pattern used is `interpolate(gettext('%(x)s ...'), {x}, true)`.
  **Important (a bug caught in Step 4):** when `makemessages -d django` adds new msgids, it can
  automatically copy the translation of some completely unrelated but text-wise SIMILAR old msgid as
  "fuzzy" (with a `#, fuzzy` + `#| msgid "..."` comment) — for example, `"Saldırı türü"` ("Attack type")
  had its translation copied as `"Saldırı Tekrarı"`'s ("Attack Replay") translation, i.e. `"Attack Replay"`
  (wrong). The good news: `compilemessages`/`msgfmt` does NOT include fuzzy entries in the `.mo` by
  default (so the wrong English text is never actually shown to the user — at worst the translation stays
  missing and falls back to Turkish). Still: after every `makemessages -d django` run, check with
  `grep "^#, fuzzy" -A2 django.po`, write a REAL translation for every fuzzy entry found, and DELETE the
  `#, fuzzy`/`#| msgid "..."` comment lines (otherwise it is skipped even if msgstr is filled in). After
  compiling, the goal is to see "0 fuzzy" in the `msgfmt --statistics` output.
  Covered so far: the top header/tabs/KPIs (Step 1) + the Live view tab (the stream list, the pause/resume
  button, connection-status messages, helpers shared across all tabs like STAGE/DETECTED_BY,
  `socTitles` — tab titles now update when the language changes too) (Step 2) + the Events tab (the filter
  form, table headers, LEVEL/EVSTATUS, filter error messages) (Step 3) + the Incidents tab (the list +
  detail panel: triage, related incidents, agent reviews, the events/actions sub-tables, shared helpers
  like KIND/STATUS/INCSTATUS/RUNSTATUS/TRIAGE_VERDICT) (Step 4) + the Responses (actions) tab (cards for
  actions awaiting approval, the actions table, the "reason" lines, the digital-twin summary,
  SL_DEMO_IMPACT_LABEL) (Step 5). **In Step 5 a few real gaps were also found and fixed in the Live view
  tab** (missed in Step 2): the top KPI cards' labels (things like
  `$('kpi-pending')...textContent='Loaded · Pending approval'`) were being overwritten with hard-coded
  Turkish text in `initSoc()` on page load — the same family of bug as the `socTitles` tab-title issue:
  a label translated with `{% trans %}` in the static HTML can later be overwritten by JS that runs with
  hard-coded Turkish text. The network map's control buttons (Local network/World map/Demo on-off/Pause
  animation) and their description text were also left untranslated in the static HTML, and were added in
  this step. **Lesson:** for EVERY static label a JS function overwrites with `.textContent=`, regardless of
  whether that function runs "once on first load" or "on every tab switch/periodically", you have to
  separately check whether that same text has been translated with gettext — `{% trans %}` only translates
  the HTML in the FIRST render, not text JS writes afterward. The Analytics tab (the time-range buttons, the
  title/aria-label/empty-state text of the four charts, the data labels passed to Chart.js — the Low/Medium/
  High LEVEL msgids are shared —, the "could not fetch chart data"/"Chart.js failed to load" error
  messages) (Step 6). In this step the `bucketLabel()` calls (the chart x-axis date/time format) for
  `toLocaleDateString('tr-TR', ...)`/`toLocaleTimeString('tr-TR', ...)` were pulled into the same pattern
  as `fmtTime()` (Step 2): it now picks `'en-US'`/`'tr-TR'` based on `document.documentElement.lang`, so
  dates no longer stay in Turkish format when the language is English. The Model evaluation (ML) tab
  (Step 7) — the single largest tab by volume: KPIs, 4 Chart.js charts, 2 confusion matrices, the
  Autoencoder/Lab/H1/label-noise tables and long explanatory text, the ML_CLASS/ML_FEATURE/ML_TYPE/
  ML_NOTES dictionaries. Here too the `pct`/`pct2`/`f2`/`f3`/`pct3` helpers and the `toLocaleString('tr-TR')`
  calls were made locale-aware (`mlLocale()`/`decSep()` — another bug from the same family as Step 2/6).
  **A new i18n pattern: msgid collision (`msgctxt`/`pgettext`).** The "Yanlış alarm" in the ML tab (a table
  header, "False alarms") and the "Yanlış alarm" in the Events/Incidents tabs (a status label, "False
  positive") are the same Turkish source text but need different English translations — since gettext
  binds a single translation to one msgid, `msgfmt` raised a "duplicate message definition" error once both
  were present at the same time. The fix: a separate translation unit was opened in `djangojs.po` with
  `msgctxt "ml_label_noise_table_header"`, and on the JS side, only on that one line, `pgettext(
  'ml_label_noise_table_header', 'Yanlış alarm')` was called instead of `gettext()` — Django's JS catalog
  (`django/views/templates/i18n_catalog.js`) also generates `django.pgettext(context, msgid)`, which is
  looked up with the key `context + '\x04' + msgid`. This pattern can recur any time the same Turkish text
  means something different in another tab — but only for a genuine collision; turning every repetition into
  `pgettext` would make catalog maintenance needlessly harder. The Asset Management (assets) tab (Step 8) —
  a small, simple tab: KPIs, inventory table headers, `ASSET_CRIT` (the Low/Medium/High/Critical msgids are
  shared with the ML tab and LEVEL, no new collision), the "could not fetch inventory" error message. The
  MITRE ATT&CK Matrix (attck) tab (Step 9) — a small tab: the intro paragraph (`{% blocktrans %}`), table
  headers (Tactic/Technique/Status — "Status" is shared/Triggered/Last seen — "Last seen" is shared), three
  KPIs (Recognized techniques/Covered techniques/Coverage rate), the row chips (Not yet covered/Covered/
  Never triggered), the summary text and the error message. The tactic names in `core/attck.py` (Discovery,
  Credential Access, ...) and the technique names (Network Service Discovery, Brute Force, ...) are MITRE's
  own official English terminology — deliberately left untranslated, the same as the language-independent
  fixed terms in ML_TYPE (Step 7) like DDoS/Bot/Heartbleed.
  **Backend-side translation also began:** the validation/error messages in `core/event_filters.py` and
  `core/incident_detail.py` are now translated with `django.utils.translation.gettext` — since
  `LocaleMiddleware` is already active, it automatically uses the request's active language, no extra
  wiring was needed. **Caution:** it is WRONG to put `gettext()` directly inside a dictionary/constant that
  is computed ONCE when the module loads (something like `SYSTEM_DECIDERS = {...}`) — it freezes in whatever
  language was active at import time, and never changes on later requests. Instead it has to go inside a
  function that is recomputed on every call (see `incident_detail.py: _system_deciders()`), or `gettext_lazy`
  has to be used. The same pattern can be applied to other backend error messages
  (`from django.utils.translation import gettext as _`, then `_("message")`) — this text is also collected
  in `django.po` (not JS, the Python side). The Zeek Log Analyzer (loganalyzer) tab (Step 10) — the upload
  form, result-table headers (Window/Score/Reasons are new; Source IP/Target/Attack type/Level are shared
  with other tabs), KPIs, empty-state/error messages. `det.attack_type` and `det.reasons` (free-form text
  produced by `sensor/rules.py`) were DELIBERATELY left untranslated — like `e.attack_type`, they are shown
  as raw text throughout the project. Backend translation also expanded in this tab:
  `LogAnalysisError` messages in `core/log_analysis.py` (file missing/too large/unreadable/empty) are now
  translated with `gettext()` — the same pattern as `event_filters.py`/`incident_detail.py`. The Source
  detail (sources) tab (Step 11) — the detail card that opens when you click an IP: the title/close button,
  four KPIs (Events/First seen/Last seen/Highest risk), the time-vs-risk chart (title, aria-label, threshold
  line labels, tooltip), the events/related-actions tables, empty-state and error messages. **A
  pre-existing translation error was fixed here:** the "Highest risk" msgid (added in Step 4 for the
  incident detail) had mistakenly been translated as "High-risk events" — but at both places it is used
  (`incd-risk`, `src-risk`) this label shows a NUMBER (the highest risk SCORE), not a count of events; it
  was corrected to "Highest risk". The Scenario Analysis / Scenario Lab (whatif) tab (Step 12) — the
  second-largest tab by volume after ML: the title/KPIs, the network-map panel (`tg-panel`, the criticality
  legend), the scenario configuration form (6 scenario options + conditional fields), the network-impact
  chart (the impact-level legend), the simulation results (KPIs, the impact table, action buttons), the
  recent-simulations history, the comparison panel, and inventory management without having to go to Django
  Admin (device/dependency/firewall-rule CRUD forms, including a 15-option role list). All the labels
  produced by JS helpers like `slImpactRows`/`slBenefitLabel`/`slScenarioLabel` were translated too.
  **A scope decision — the free-form `verdict.note`/`security_benefit.note` text of sandbox (demo) mode was
  deliberately left untranslated:** these notes are written into the EXACT SAME fields
  (`sl-verdict-note`/`sl-benefit-note`) that the real backend (`core/whatif.py`) produces; since real-mode
  text is already considered out of scope (see Step 10), translating only demo mode would look inconsistent
  when the language changes — both were left in Turkish. By contrast, the sandbox's own error/status
  messages were treated as normal UI text and translated. The summary text sent to CyberGuard
  (`slCyberGuardAnalyze`) was not translated since it's an LLM prompt never shown to the user (CyberGuard is
  already out of scope). The sample (sandbox) data in the `SL_DEMO_*` constants — device/dependency/rule
  lists, history labels/times — was translated like normal static text, since it's promotional content that
  mirrors the real interface one-to-one.
  A full file scan (Step 13) done before starting to translate the "All records" tab uncovered, before that
  tab's own content, a subsystem under the Overview ("overview"/"all") tabs that had never been translated
  at all — the claim in Steps 2/5 that the "Live view tab" and "network-map control buttons" covered
  everything turned out not to cover this subsystem: the alert-badge-list area above the world-map/local-
  network panel (`soc-map-notice`, the "Review connections from the list" summary, the `soc-grid` headers
  SOURCES/ATTACK TYPES/RECENT EVENTS + the demo/real badge, the risk legend, "Waiting for data…"), the event
  detail window that opens when you click an event (`soc-event-dialog` — the Source/Target/Time/Risk score/
  Incident/Model's verdict/LSTM/Autoencoder field labels, the summary/related-events headers, the
  XGBoost/Autoencoder/LSTM "why this class" explanation panel), and the browser-stored asset-alias window
  (`soc-assets-dialog`). On top of that, the Attack Replay tab's title and command-line instruction
  paragraphs also turned out — contrary to what earlier steps had claimed — to have never been translated at
  all, and were translated in this step. The session-expired banner in `loadSnapshot()` missed in Step 2,
  the "Last successful data fetch" sync text, the "Could not fetch data" error toast, and the same function's
  `toLocaleTimeString('tr-TR')` hard-coded-locale bug (the same family as the fmtTime/bucketLabel/mlLocale
  bugs in Steps 2/6/7) were also fixed. **A scope decision — the `role` field of the demo devices was NOT
  translated:** the `role` field in `SL_DEMO_DEVICES` (unlike `d.role` in the real inventory) is never read
  by any render function, i.e. it is never shown on screen at all — there is no benefit to translating a
  field that is never displayed. This step also cleaned up a few small gaps left over from earlier steps: a
  chart title in the ML tab that had never been translated, and a few previously-`gettext()`-wrapped messages
  that had never been added to `djangojs.po` (the parameterized form of the digital-twin summary,
  device/rule deletion confirmation messages, etc.).
  The "All records" (Step 14) tab itself was checked last — it was confirmed that this tab has no content
  of its own: it just shows the sections of all the other tabs at the same time (by removing the `soc-off`
  class) and calls their load functions together; its own title/subtitle had already been translated in an
  earlier step. During this check, two real gaps were found that earlier regex scans — which only looked
  for Turkish-specific characters (ç/ğ/ı/ö/ş/ü) — had missed: the live clock in the top toolbar
  (`soc-clock`) was stuck with `toLocaleTimeString('tr-TR')` (fixed, the same fmtTime/bucketLabel/mlLocale/
  loadSnapshot family), and the Responses tab's own approve/reject/rollback buttons' toast/error messages
  (the `act()` function) — unlike the parallel Incident function — had never been translated at all, even
  the `gettext('no live connection')` call was missing. Both were fixed. **Lesson:** a scan that only looks
  for Turkish-specific characters misses ASCII-compatible Turkish words like "Eylem" ("Action")/"tamam"
  ("ok")/"hata" ("error"); these need a separate word-list scan too.
  **Step 15 — a real production bug (unrelated to i18n content):** a user reported that nothing happened
  when clicking TR/EN in the live panel. The root cause wasn't in the translation content, it was in the
  CSP: the `_csp()` function in `core/views_panel.py` was sending `"form-action 'none'"` — this caused the
  browser to block ALL form submissions, including the panel's OWN language-switch form
  (`action="{% url 'set_language' %}"`, a POST to the same origin) (DevTools console: "violates ...
  form-action 'none'. The request has been blocked."). That's why restarting the container or a hard reload
  made no difference — the problem wasn't on the server, it was the browser's security policy. Because
  Django's test client never enforces CSP at all (tests that POST directly to `/i18n/setlang/` always
  passed), none of the previous 14 steps had caught this. The fix: `form-action 'none'` →
  `form-action 'self'` (the same pattern already in `core/views_website.py`) — form submission to another
  origin is still blocked, only same-origin is now allowed. A new test:
  `test_csp_allows_the_panels_own_language_switch_form_to_submit` (directly checks both the CSP header AND
  that the form's action really is same-origin). **Lesson:** for security headers enforced only in the
  browser (like CSP), the test client's "request was processed successfully" result proves nothing — the
  content of the header itself has to be verified separately.
  **Still out of scope:** the CyberGuard (copilot chat) interface, and text the backend produces freely such
  as event summaries/triage evidence text (`core/rules.py`, `core/triage.py`, `core/whatif.py`/
  `core/actions.py`, the `reasons`/`attack_type` produced by `sensor/rules.py`) — this is a much bigger job
  and needs to be assessed separately — to be added tab by tab in later steps. When adding new Turkish text:
  if the template uses `{% trans %}`, run `makemessages -l en -d django`; if JS uses `gettext()`, run
  `makemessages -l en -d djangojs -e html` (check the output, add by hand if anything's missing); if the
  Python side uses `gettext as _`, run `makemessages -l en -d django` again; check for fuzzy entries in both
  cases (see above); then add the English translation to the relevant `.po` file and run
  `python manage.py compilemessages`.

- **Pending-approval actions** get Approve / Reject buttons on their cards. The card shows the target's
  identity and the reason (attack type, risk, whether the target is the event's source address, who
  proposed it); these lines only ever come from structured fields, the event's free-form text (summary,
  log) is never shown on the card. Approving host isolation or a configuration fix needs two clicks ("Are
  you sure?"). Applied blocks and isolations get a **Rollback** button.
- The buttons call the `ids:approve_action`, `ids:reject_action`, `ids:rollback_action` RPCs; the decision
  still goes through an authenticated session whose role allows it and the `core.actions` policy layer. If
  the role isn't allowed, the buttons aren't shown in the panel at all (the server still returns 403).
- Because event fields may be under attacker control, they are only ever rendered via `textContent`; the
  page ships with a strict nonce-based CSP (the only external connection is Centrifugo).
- The **Overview** section has charts for 1 hour / 24 hours / 7 days: events over time (by level), attack
  types, the top event-generating sources, and action statuses. The data comes from the
  `GET /panel/api/stats/?range=1h|24h|7d` endpoint (needs a panel role; it only returns counts and short labels,
  never event summaries/features). It refreshes within a few seconds of a live event arriving, and also
  once a minute regardless.
- **Model evaluation** tab: not live data — it shows, as-is, the offline evaluation file written by
  `ml/export_report.py` (`backend/core/ml_report.json`) (`GET /panel/api/ml/`) — the comparison of XGBoost
  against rule-based detection, the confusion matrix, the equal-false-alarm (H1) and label-noise sections.
  `ml/export_report.py` has to be rerun whenever the data or the model changes; the methodology and the
  ML-1..7 stages are in [`ml/README.md`](ml/README.md).
- **Asset Management** tab: a manually recorded device inventory (`Device`, service/software version
  `DeviceService`, known CVE `Finding`) and summary KPIs — assets, critically at-risk devices, open
  findings, active exploitation (`GET /panel/api/assets/`, see `core/assets.py`). CVE severity/exploitation
  information is not stored here, it is queried live from CISA KEV/EPSS on every page load
  (`core/threat_feeds.py`) — so there is never two separate, potentially diverging "how critical is this"
  sources. Editing is done not from the panel but through Admin (`/admin/`).
- **MITRE ATT&CK Matrix** tab: MITRE's 14 enterprise tactics (`core/attck.py:TACTIC_ORDER`, in their
  official order) and the all-time actual trigger status of the techniques the sensor actually RECOGNIZES
  (currently only 2: `port_scan`→T1046/Discovery, `brute_force`→T1110/Credential Access)
  (`GET /panel/api/attck-matrix/`, see `core/attck.py:coverage_matrix`). The coverage rate is calculated
  NOT against MITRE's ENTIRE enterprise matrix, but only against the number of techniques the system
  recognizes (e.g. 1/2 = 50%) — otherwise it would produce a misleading/meaningless ratio like 2 out of
  ~200 techniques. Empty tactics honestly show that the sensor cannot yet detect that stage; there is no
  fabricated technique row.
  Tactic names are shown in the interface language; each technique row links to the latest real incident
  (`last_incident`). Attack replays are not counted.
- **Attack lifecycle** (in the incident detail, `core/attck.py:lifecycle`): the 14 tactics sit on a line from
  left to right; stages this attack went through are filled, those of related attacks (same target, another
  IP, close in time; `core/correlation.py`) are hollow circles. Below, the steps are listed in time order:
  tactic, technique, who (this attack or a link to the related incident), first seen. Tactics come from the
  attack types of the incident's events, not its summary type; if one IP scanned and then tried passwords,
  both stages show. Unknown types are not invented.
- **Analyst notes** (in the incident detail, `core/incident_notes.py`): short notes such as "Lab attack, the
  server owner has been told" (up to 1000 characters, Ctrl+Enter adds one). Writing is open to roles that can
  decide incidents, reading to everyone with a panel role. Notes are not editable and cannot be deleted from the
  panel; each lands in the audit log (`incident_note_added`) with its author and text and goes into the PDF
  report. Only an admin can delete a note written by mistake (e.g. with personal data) from Admin → Incident
  notes, and the deletion is logged too. Note text is never sent to the AI agents or CyberFocus AI.
- **Incident report (PDF)** ("Save report as PDF" in the incident detail, `core/incident_printout.py`,
  `/panel/incident/<id>/report/`): opens an A4-ready report in a new tab and brings up the browser's print
  dialog; choose "Save as PDF". The report holds status and times, the AI assessment (or says plainly there
  is none), the lifecycle, triage evidence, the latest 12 events, the actions and who decided them, and
  related incidents. No PDF library or fonts are needed on the server. Opening a report is written to the
  audit log; incidents from an attack replay carry a warning.
- **Browser notifications** ("Notifications: Off/On" in the header): turning them on asks for the browser's
  permission. While the panel is in the background (another tab or a minimized window), a high-risk event
  raises an operating-system notification; clicking it brings the panel forward and opens the incident. No
  notification appears while the panel is in front (the event is already in the feed), attack replays never
  notify, and one incident notifies at most once every 2 minutes. The choice is kept per user in the browser.
  Notifications only work over HTTPS or on localhost (a browser rule).
- **Response time** (Analytics → Overview, `core/response_times.py`): three medians and the 90th percentile
  from real incidents opened in the selected range. **Detection:** from the start of the 10 s window in which
  the sensor produced the event (the time in the Zeek log) to the moment the event lands in the panel; the window
  length and Zeek's logging delay are included. **Proposal:** from the first event to the agent's first proposed
  action. **Decision:** from the proposal to a human's approval or rejection (expired actions and those applied
  on their own in the enforce tier are left out). The median is used instead of the mean because a single
  approval left waiting overnight would skew the mean. Attack replays are not counted; their proposal and
  decision times are shown on a separate line (detection time is meaningless for a replay, as the window time
  belongs to the day of the recording).
- **Live indicator** (in the header next to the logo): the state of the Centrifugo connection. While connected
  the green dot pulses with a slowly spreading ring and reads "Live · last event 12 sec. ago"; while connecting it
  blinks orange, and when unreachable it turns red "Disconnected". Hovering explains what it means (e.g. that the
  approval buttons do not work without a connection).
- **Your place stays in the address:** the current tab is written to the address (`#actions`, `#tools/replay`,
  `#incidents/4`, `#ai/overview`). Reloading the page or switching TR/EN brings the panel back to the same tab and
  open incident; sharing that address opens the same place. No browser history entries are added.
- **Attack replay** (under Tools, `core/replay.py`): plays an attack recorded in the lab
  (`core/sample_logs/`: the 17 November and 24 December recordings) through the real pipeline with "Play".
  The recording goes through the sensor's own code (`sensor/`: zeek_reader → features → rules, optionally
  XGBoost + Autoencoder + LSTM); each detection enters the pipeline via `ingest_event(payload, replay=True)`
  as if the sensor had sent it: it lands in the live feed, an incident opens, the agent(s) investigate and may
  propose. Speed ×1 (the recording's own gaps), ×10 or ×30; at most 20 s between two detections. The page first
  shows what the recording holds (time, source → target, type, level, score) and how long it takes, and marks
  rows as "sent" while playing. To keep it apart from real traffic:
  - Replay events and incidents are flagged `is_replay` and carry a "replay" label in the lists; they get their
    own incident even while a real incident for the same IP is open.
  - Replay actions are never really applied at any mode (enforce included): automatic or approved, they are
    recorded as a dry run and no email is sent (`core/actions.py`).
  - "Delete replay records" removes the events, incidents and actions that came from replays and leaves real
    records alone; the audit log stays.
  - They stay out of every figure that describes real traffic: MITRE ATT&CK coverage, Analytics statistics, the ML
    export (decisions on replays are not labels), the network map's observed links. Related incidents, triage
    history and the false-positive assessment compare real with real and replay with replay.
  Playback runs in the background of the web process (so it doesn't occupy the worker queue and hold up
  investigations), one replay at a time; if the server restarts, an unfinished run is closed as "interrupted".
  Playing, stopping and deleting need the decide-action permission (Responder, Administrator); the panel runs
  no shell command, it only reads the fixed recordings in the project. The lab-machine command for sending your
  own Zeek recording (`sensor/detect.py --send --delay`/`--follow`) is at the bottom of the page.
- **Logo**: a seven-blade aperture mark next to "CYBERGUARD" in widely spaced capitals
  (`core/templates/brand/`, shared by the site and the panel). On the site's first load in a session the
  mark spins in and the letters sharpen from left to right; on hover the mark turns by one blade. No
  animation when reduced motion is preferred. The tab icon is `/site/favicon.svg` (PNG for older browsers,
  `apple-touch-icon.png` for iOS); README images live in `docs/brand/`.
- **Zeek Log Analyzer** tab: analyzes an uploaded `conn.log` (+ optional `ssh.log`) file with the EXACT
  SAME rule logic the sensor uses LIVE (`sensor/zeek_reader.py` + `features.py` + `rules.py`, see
  `core/log_analysis.py`) — "what would this traffic have triggered in production?". READ-ONLY: it never
  writes an Incident/Event, it only shows a report (`POST /panel/api/log-analyzer/`). The sensor code is
  mounted read-only into the backend container in `docker-compose.yml` (`sensor/:/app/sensor_lib:ro`) — a
  SINGLE source stays, nothing is copied. The ML models (XGBoost/LSTM/Autoencoder) are out of scope in this
  first version, only the rules run. Upload size is capped at 5 MB.
  Two lab logs ship with it for trying it without an upload (`core/sample_logs/`): the 17 November run
  (port scan, SSH brute force, normal traffic) and the 24 December SSH attack from the home page. Since the
  lab's run log (`runs.jsonl`) comes along, the report shows what was actually run in the lab next to what
  the rules found: "detected · N windows" or "missed" for each attack run, "no false alarm" or the number of
  false alarms for normal traffic. Rule reasons (produced in Turkish by the sensor) are translated to the
  interface language.
- **Event filters** (above the Events table): source-IP prefix, attack type (also searchable by typing),
  minimum level, and time range; these work together. The query runs on the server via
  `GET /panel/api/events/`, over the entire history (the newest 100 rows are shown, the matching total is
  printed). While a filter is active, incoming live events are matched against the same rule.
  Parameters are strictly validated (no LIKE wildcard in the IP prefix, an invalid value returns 400).
- **Source detail (timeline):** clicking an IP in the tables or in the "Top event-generating sources" chart
  opens that source's card (`GET /panel/api/source/?ip=`): event count, first/last seen, highest risk, a
  risk-over-time chart (the low/medium/high thresholds as dashed lines), events and actions related to that
  IP. You can see the persistence bonus's risk steps in this chart. While the card is open it refreshes when
  a related new event arrives; closes with Esc or the Close button. The IP is validated on the server with
  `ipaddress`; the event's raw `features` field is never sent.
- **Live stream:** every step from sensor to response (event received, queued, agent review, policy
  proposal, apply/reject, notification, expiry) streams to the panel from the `events:pipeline` channel at
  the same time it is written to the audit record; newest on top, a new row is briefly highlighted, can be
  made readable with "Pause". The channel uses the same Centrifugo proxy authorization as the others (no
  JWT, only an authenticated session with a panel role). Only allow-listed fields are published (step, target,
  outcome, event/action number; the agent's note only at the review step) — error text and `detail` content
  never reach the panel. On page load the last 40 steps come from a snapshot.
- Client libraries (`centrifuge-js 5.7.4`, `chart.js 4.6.1`) are served from the repo's own
  `backend/core/vendor/`, from your own server (no CDN, no internet needed, no external script source in the
  CSP). Integrity (SRI) hashes are checked in the browser (tests compare the hashes against the files); if
  loading fails the panel reports it with a warning. Chart.js draws to canvas, it never parses labels as
  HTML.
- Optional environment variables: `RT_SESSION_TTL_SECONDS` (default 300; how long until a revoked session's
  connection is closed), `RT_PUBLIC_PORT` (8001), `RT_WS_URL` (if empty, derived from the page's own host
  name).

### Two models: small and large tasks (Claude + OpenAI)

Event investigation and the CyberGuard chat reach the model through `core/llm.py`. Each task is first
classified as small or large, then sent to the provider assigned to that class:

| Task | Class | Default model |
|---|---|---|
| Short chat question (Advisor/Analyst mode) | small | OpenAI `gpt-6-luna` |
| Investigating a low/medium-risk event | small | OpenAI `gpt-6-luna` |
| Response mode (may propose actions) | large | Claude (`AGENT_MODEL`) |
| Question longer than 500 characters, conversation of 10+ messages | large | Claude |
| Request containing "report", "analyze", "compare", "root cause", "timeline"… (Turkish too) | large | Claude |
| Investigating a high/critical-risk event (may lead to a block proposal) | large | Claude |

The rules are deliberately simple: under every answer and every investigation the panel shows which
model ran and why (e.g. "gpt-6-luna · small task (short question)"). Which provider does which class is
set in `.env` (`AI_SMALL_PROVIDER`, `AI_LARGE_PROVIDER`, optionally `AI_SMALL_MODEL`, `AI_LARGE_MODEL`).
With only one key, every task goes to that provider; small tasks to its small model (`claude-haiku-5-5`
for Claude).

In CyberGuard, the **Model** picker under the message box (Automatic · OpenAI · Claude) lets you choose the
chat's provider by hand. That provider's small or large model is still picked by the rules; the choice is
remembered in the browser and shown as "your choice" under the answer. A provider without a key has its
button disabled. With a manual choice an error is shown instead of silently switching to the other
provider. Event investigations are always routed automatically.

Once a provider is picked, a row with that provider's models under readable names (Haiku 5.5, Sonnet 5.6,
GPT-6 Luna…) appears below it. With "Automatic" the small/large split applies; with a model picked, every
message in that chat goes to that model. The
list holds only `AI_ANTHROPIC_MODELS` and `AI_OPENAI_MODELS` from `.env` (comma-separated) plus the
small/large models; the server refuses any other model name, so no arbitrary, expensive model can be
called from the panel. To keep costs down each provider can also be pinned to a single model:

```
AGENT_MODEL=claude-sonnet-5-6
AI_ANTHROPIC_SMALL_MODEL=claude-sonnet-5-6
AI_OPENAI_SMALL_MODEL=gpt-6-luna
AI_OPENAI_LARGE_MODEL=gpt-6-luna
```

The "reasoning" setting is only sent to OpenAI models that support it (gpt-5 and later, the o series); if
an older model such as `gpt-4o-mini` is configured, requests still work.

CyberGuard follows the interface language: all of the window's text and the suggested questions appear in
the chosen language, and with the English interface the model also answers in English (a language note is
added to the system prompt). On an error the message also names the error type (e.g. `NotFoundError`: wrong
model name, `AuthenticationError`: invalid key); the error's details are not shown. Event investigation
summaries stay in Turkish.

If a provider fails (quota, outage) the same task is retried once with the other provider — but only if
the user hasn't seen any text yet and no tool has run, so an action proposal is never created twice. If
both fail, event investigation falls back to RuleAgent as before. Whichever provider the model comes
from, tool results go through the same `injection_guard` and action proposals through the same policy
layer; security decisions are not left to the model. On the OpenAI side the Responses API is used with
`store=False`, so investigation data is not stored at OpenAI.

### AI team: four specialist agents

With `AGENT_BACKEND=core.ai_team.TeamAgent` an event is investigated not by a single agent but by four agents that
split the work and run in sequence (`core/ai_team.py`):

| Agent | Job | Tools | Model |
|---|---|---|---|
| Triage | classifies the event and decides whether to dig deeper (`KARAR: ARAŞTIR / İZLE`) | source history, similar sources | small |
| Investigator | gathers evidence: incident and timeline, related incidents, past attacks, why it was classified so | read-only | large for high/critical risk, small otherwise |
| Response | tries options on the digital twin and proposes an action if needed | digital twin + `propose_action` | large |
| Reporter | writes the analyst's report from the other three agents' notes | none | small |

Each agent is a separate model session and sees only its own tools; a call to any other tool is refused. Only
the Response agent can propose, and its proposal still goes through the same policy layer (protected targets,
human approval, TTL). One agent's notes are handed to the next inside `<ekip_notlari>`, marked as data, not
instructions. If Triage says "monitor" and the event isn't high/critical, Investigator and Response are skipped
(fewer API calls); for high/critical events the whole team always runs. If an agent fails the team carries on
with the remaining notes; if none can run, investigation falls back to RuleAgent.

In the panel, the "Investigations" part of the incident detail shows the four agents side by side: model,
duration, note and tool calls. Each finished agent adds a step to the live feed ("Triage agent finished"). The
agents write their notes in Turkish.

### CyberFocus AI tab

The panel's "CyberFocus AI" tab is the assistant as a full page; the bubble in the bottom-right corner stays as well. On the
left are the saved conversations (grouped as Today, Yesterday, Previous 7 days and Older, with "New conversation"
on top), in the middle a wide message area, at the bottom the input box with the provider and model choice, and
at the top the working mode (Advisor, Analyst, Response). An empty conversation shows suggested questions under
the input box.

The tab is not a copy of the bubble: when it opens, the bubble's own panel parts (message stream, conversation
storage, mode and model choice) move into the page, and they move back to the bubble when you leave the tab. So
the same conversation continues in both places and the same code runs (`aiPageEnter` / `aiPageLeave`,
`panel.html`).

In the nav the tab sits at the far right, set apart by a thin line, with the logo mark in front. The mark moves
only while something is happening: it turns blade by blade while a reply is being written (in the bubble too),
and while an AI agent investigates an event (`AGENT_BACKEND` team or single agent) a green dot shows next to
it. It starts with the event record and goes out with `investigate_event` or the Reporter's step. With reduced
motion turned on, nothing moves.

The chat itself (on the page and in the bubble):

- **Rich answers:** the model's answer is turned into a safe markdown subset (headings, lists, tables, code,
  bold). No HTML is parsed; every piece is built with the DOM. IPs (source page), `Incident #12` (incident detail)
  and CVEs (NVD) in the answer are clickable. Below it are "Copy" and, for the latest answer, "Regenerate"; a
  regenerated answer replaces the old one in the stored conversation.
- **Live thinking steps:** while the assistant calls a tool (`tool_start` event) what it is doing appears line by
  line in plain words ("Checking the history of 10.77.0.20"); when the answer is done it folds into "Looked into it
  in 3 steps".
- **Approval card in the chat:** when a proposal is made in Response mode a card opens inside the answer: kind,
  target, time left to decide, block duration, reasons, the predicted impact on the digital twin and Approve /
  Reject. The card is fed by the panel's action list and approval goes the same way as on the Responses tab (RPC,
  policy, permission).
- **Ask with context and follow-ups:** "Ask CyberFocus AI" in the incident detail and the event drawer opens the chat
  with that record as context. Under each answer, 2–3 follow-up questions derived from the IPs, incidents and CVEs
  in it appear (the model generates nothing extra).
- **Shift summary:** a new conversation shows the last 8 hours above the greeting: new incidents, proposals awaiting
  approval, event count and the riskiest source (`/panel/api/ai/shift/`, `ai_overview.shift_summary`). Attack replays are
  not counted and are listed separately if any. "Summarize" has CyberFocus AI talk it through.
- **Ctrl+K (Cmd+K on a Mac):** opens a small question box on any tab; the answer comes in the window on the right (in the
  open conversation if you are on the CyberFocus AI page) and the page you are on stays.
- Each row in the conversation list has a "⋯" menu with Rename and Delete; clicking the conversation title renames it too.
- Steps and proposals are stored with the assistant message and come back when the conversation is reopened. Only
  role and text go back to the model as history.

The "Team and usage" link at the bottom of the list opens a second view (`/panel/api/ai/`,
`core/ai_overview.py`):

- **Status:** which agent investigates events (team, single agent or rule-based), which provider and model small
  and large tasks currently go to, which API keys are set; how many team, single-agent and rule-agent
  investigations and CyberGuard chats there were in the last 24 hours or 7 days.
- **Team:** each of the four agents' job, model class and tools, and how many times it ran, was skipped or failed
  in the chosen period, with its average duration.
- **Recent team runs:** source, level, triage decision, whether a proposal was made, total duration and the first
  lines of the report; each row links to its incident.
- **Usage:** calls and input/output tokens per model. Tokens are the usage the provider reports in its response;
  event investigations (`AnalysisRun.detail["usage"]`, per agent for the team) and CyberGuard chats (the audit
  log's `used_model`, `tokens_in`, `tokens_out`) are counted together. No cost is calculated.

### CyberFocus AI (chat-based security assistant)

The product is called CyberGuard; the assistant inside it is called CyberFocus AI (it used to be called
CyberGuard; the `copilot`, `cg-*` and `cyberguard_chat` names in the code are unchanged). A floating widget in the panel's bottom-right corner (`core/copilot.py`, `POST /panel/api/copilot/`). The
reply doesn't arrive all at once, it streams piece by piece as the model generates it (SSE,
`text/event-stream` — `CopilotAgent.reply_stream`, via the chosen provider's streaming API, see core/llm.py); the
user doesn't have to wait for the whole response to finish. Only request validation (an empty/too-long
message, an invalid mode, an unauthorized Response attempt, a missing API key) results in a plain JSON error
response (400/403/503); an error that occurs after streaming has started is now reported not via an HTTP
status code but via a `{"type": "error", ...}` event inside the stream. There are three operating modes
(switched from within the panel, via the three buttons above the chat box):

- **Advisor**: no panel tools at all, gives only general security information/advice — never touches live
  data.
- **Analyst**: makes read-only panel queries — open incidents, events, source-IP history, CVE/KEV/EPSS, the
  summary report, traffic anomalies, historical incident search, and threat-hunting queries (first-seen
  sources, night-time hours, sources with similar behavior — see the "Threat Hunting" section). Cannot
  propose actions.
- **Response**: alongside the Analyst's tools, can also use `propose_action` (can create a security
  proposal). Only for users with the `core.use_cyberguard_response` Django permission — without the
  permission the backend returns a 403 (superuser accounts are automatically authorized; for others, grant
  the "Can use CyberGuard Response mode" permission to the user under the `Action` model in the admin
  panel). The permission is checked separately both at the request level
  (`views_panel.copilot_view`) and inside `CopilotAgent.reply` (defense in depth); if the second check
  fails, it silently falls back to Analyst, never escalates to Response.

**Conversations (persistent history)**: every chat turn (user message + assistant reply) is automatically
written server-side to a `CopilotConversation` (`core/copilot_conversations.py`, `core/models.py`) — there
is no manual "save" step. The "Conversations" dropdown in the panel shows past conversations (the title is
auto-generated from the first message, most recently updated on top); clicking a conversation restores it,
"+ New conversation" starts a new record, ✕ deletes it. The active conversation's ID is kept in the browser
(`localStorage`), so even if the page is refreshed or the panel closed, you automatically continue the same
conversation. Endpoints: `GET/POST /panel/api/copilot/conversations/`,
`GET/PATCH/DELETE /panel/api/copilot/conversations/<id>/` (all require a panel role). If saving fails (e.g. a DB
issue) the chat stream itself is NOT interrupted, only that turn goes unlogged and unsaved — "conversations
should never be lost" and "the chat stream should never be interrupted" are deliberately kept separate.

Security layers:
- Every proposal coming from CyberGuard (`proposed_by="cyberguard"`) ALWAYS waits for human approval no
  matter the stage (`AUTO_REMEDIATION_MODE`) — automatic `enforce`-stage approval is specific only to the
  sensor-triggered autonomous agent (`claude-agent`/`rule-agent`). Approval uses the exact same
  Approve/Reject flow the panel already has; there is no separate approval mechanism for CyberGuard.
- Every chat turn, mode switch, unauthorized Response attempt, and every proposal is written to the
  `AuditLog` (`core/audit.py`).
- `core/injection_guard.py`: before any result coming back from a tool is sent to the model, (1) sensitive
  data (password/token/API-key-like patterns) is stripped out, (2) text coming from the network/logs (the
  event's attacker-controlled fields like "summary", "attack_type", "target_host") is scanned for patterns
  resembling embedded commands aimed at the model — if found, the data is NOT deleted (it may be needed for
  analysis), only an explicit warning tag is added and it is logged to the audit record. The same layer is
  also used by agent.py's single-event agent.
- There is no direct access to the terminal or the database in any mode; the only write path is
  `propose_action`, which itself goes through the policy layer (`core/actions.py`).

#### Scenario Analysis (What-If): not prediction, computation

The system is no longer just a chatbot — BEFORE making any real change, it can run a deterministic, LLM-free
analysis engine (`core/whatif.py`) over the known network topology/device dependencies/firewall rules. Five
scenarios:

1. **What if I close a port?** (`close_port`) — lists the devices that depend on that port and their
   criticality.
   In the panel the port is not typed in: once a device is picked, its recorded services are listed with
   how many devices depend on each, and the one with the most dependents is preselected ("Another port…"
   covers a port that isn't listed). The result notes follow the interface language.
2. **What if I isolate a device?** (`isolate_host`) — lists both the devices that depend on it and the
   devices it depends on (both directions).
3. **What if I change/disable a firewall rule?** (`firewall_rule_change`) — re-evaluates all known
   dependencies in the rule's BEFORE/AFTER states, and reports which connections would be cut/opened.
4. **What if I don't fix a vulnerability?** (`vulnerability_risk`) — uses the existing KEV/EPSS lookup
   (`agent_tools.lookup_cve`), enriched with the target device's criticality and dependent count if
   available.
5. **Is it safe to mark an alert as a false positive?** (`false_positive_safety`) — looks at whether there
   are other events/confirmed incidents from the same source, and how critical the target device is.

**Data model (`core/models.py`): `Device`, `DeviceService`, `Dependency`, `FirewallRule`, `ScenarioRun`.**
This project has no real network discovery/monitoring infrastructure, so a hybrid approach was used:

- **Manually entered (`Dependency.Source.MANUAL`)** records — the trusted baseline truth. `Device`/
  `DeviceService`/`FirewallRule`/`Dependency` can now also be added and deleted, without going through
  Django Admin, from the "Network inventory management" section in the panel's **Scenario Lab** tab (admin
  still works too).
- **Observed (`Dependency.Source.OBSERVED`)** records are automatically extracted from `Event` history
  (last 30 days, an hourly periodic task) by `core/topology.py:refresh_observed_dependencies()` — but this
  only reflects traffic the sensor already flagged as suspicious/an attack (there is no full "normal
  traffic" log kept), so OBSERVED records are always marked separately as "unverified" in the panel and in
  CyberGuard's replies, and are never mixed with MANUAL records.
- **`ScenarioRun`**: a stored simulation record saved via "Save scenario" from the panel — on save the
  result coming from the client is NOT trusted, the same scenario is RE-RUN on the server via
  `core/scenario_runs.py:run_and_save()` and stored that way. Records with `is_demo=True` (nothing is ever
  "saved" in Sandbox mode, see below) never get mixed with real-environment statistics.

**Explainable scoring and the network-impact graph (`core/whatif.py`)**: each of the five scenario
functions now also returns three additional fields — none of them left to AI, all derived from already-
queried structured data:
- `operational_risk_score` (0-100): a band + bonus computed from the verdict level and the number of
  affected/mandatory dependencies; if data is insufficient (`level == "unknown"`) it returns `null` instead
  of a made-up number.
- `security_benefit`: whether the action actually increases security or not (e.g. loosening a rule is NEVER
  counted as a security gain; if a CVE isn't in KEV it returns "unknown", never "low").
- `graph`: a sparse structure carrying the directly/indirectly affected devices and the edges between them
  (`nodes`/`edges`, status-labeled: `unaffected`/`indirect`/`affected`/`target`) — the panel's "Network
  impact" visualization uses this. For scenarios with no topological concept (vulnerability/event-based:
  `vulnerability_risk`, `false_positive_safety`) it returns `graph.not_applicable: true` — instead of a
  made-up graph.

**All three access surfaces use the same engine** (so they give consistent results):
- **CyberGuard chat**: the `simulate_what_if_close_port`, `simulate_what_if_isolate_host`,
  `simulate_what_if_firewall_rule_change`, `assess_what_if_vulnerability_risk`,
  `assess_what_if_false_positive_safety` tools (in Analyst and Response mode, read-only).
- **Scenario Lab panel** (a panel tab, replacing the old "Scenario Analysis" form): a scenario-specific
  stat strip (network assets/dependencies/saved+high-risk scenario counts), the configuration form on the
  left, the interactive network-impact graph on the right; the result card has operational risk/security
  benefit/affected-service table, **Save scenario** (`POST /panel/api/whatif/save/`), **Add to comparison**
  (two records side by side), and a history list of past simulations (`GET /panel/api/whatif/history/`).
  The "Analyze with CyberGuard" button now sends the ALREADY-computed result straight into the chat (it
  does not recompute it, only has it commented on) — sending always happens with this single click, the
  analyst never edits the text by hand but always clicks by their own decision.
- **Sandbox mode** (the button in the panel's top right): entirely client-side, shows the
  `close_port`/`isolate_host` scenarios on a fixed/fictional demo network — it NEVER touches real
  `Device`/`Dependency`/`FirewallRule` data, sends no request to the server, nothing is saved; the stats
  and "recent simulations" are also fixed sample values (so they're never confused with real-environment
  numbers).

**New API endpoints** (all require a panel role; inventory writes need Security Engineer, saving/deleting scenarios Analyst or above — see `core/views_panel.py`, `core/rbac.py`):
`GET /panel/api/whatif/stats/`, `POST /panel/api/whatif/save/`, `GET /panel/api/whatif/history/`,
`GET|DELETE /panel/api/whatif/history/<id>/`, `GET|POST /panel/api/topology/devices/`,
`GET|PATCH|DELETE /panel/api/topology/devices/<id>/`, `POST /panel/api/topology/devices/<id>/services/`,
`DELETE /panel/api/topology/devices/<id>/services/<id>/`, `GET|POST /panel/api/topology/dependencies/`,
`DELETE /panel/api/topology/dependencies/<id>/`, `GET|POST /panel/api/topology/firewall-rules/`,
`GET|PATCH|DELETE /panel/api/topology/firewall-rules/<id>/`.

### Cyber Digital Twin: network map, predicted impact, and lateral movement

Built on `core/whatif.py` and `core/topology.py`, three new capabilities, all without making a real change:

1. **Network map** (always an open panel in Scenario Lab, `core/topology.py:full_graph()`,
   `GET /panel/api/topology/graph/`): independent of any particular scenario, draws ALL devices and
   dependencies in the inventory as-is — with its own criticality color scheme (separate from whichever
   scenario's "affected" marking).
2. **Predicted impact BEFORE a proposal is approved** (`core/actions.py:_predicted_impact`, the
   `Action.predicted_impact` field): when the agent proposes a `block_ip`/`isolate_host`, the same impact is
   computed on the digital twin via `whatif.isolate_host` before it is applied and shown on the approval
   card — so you can say "the agent proposed this, we tested it on the twin, here's its impact". If the
   target isn't a device known to the inventory (e.g. the attacker's own IP) this is ITSELF a useful result:
   "not one of our known devices". If the pre-simulation errors out, the proposal itself is never
   blocked/delayed, the field is simply left empty.
3. **Scenario 6 — Lateral movement risk** (`simulate_what_if_lateral_movement_risk`,
   `whatif.lateral_movement_risk`): "if this device is compromised, where could the attacker jump to next?"
   — computes, via BFS over the dependency chain (default maximum 3 hops), which devices could be reached,
   at what hop, and at what criticality. Only the device's OWN OUTGOING dependencies are followed (the
   assumption of abusing already-established access); can be called from chat just like CyberGuard's other
   What-If tools.

The map is drawn in layers: a device sits above the devices it depends on (clients and the load balancer
at the top, services everyone relies on such as the database and authentication at the bottom), and
devices with no dependencies get a separate last row. As the device count grows the map gets wider
instead of shrinking its text.

**Sample network (for demos and trying things out).** With an empty inventory the simulator has nothing
to show; one command loads a small 19-device company network: firewall, VPN, load balancer, two web
servers, API, two databases, cache, authentication, DNS, mail, file, backup, monitoring, sensor, two
workstations and the lab target machine (10.77.0.10). It comes with 33 services, 19 dependencies
(hard/soft), 18 firewall rules and 7 real CVE findings (Log4Shell, regreSSHion, HTTP/2 Rapid Reset…).
The rules are written so that every dependency's traffic is allowed (evaluation is a whitelist).

```bash
docker compose exec backend python manage.py seed_demo_network          # load (re-running creates no duplicates)
docker compose exec backend python manage.py seed_demo_network --clear  # delete only the sample network
```

The descriptions of the added devices and rules start with `[örnek ağ]`; `--clear` deletes only those
(and the services, findings and dependencies attached to those devices). If a device with the same name
or IP was added by hand it is left alone and its sample counterpart is skipped. The panel's sandbox mode
is unaffected; it uses its own built-in demo data.

### Explainable AI (XAI): "why was this event classified this way?"

Since the backend can't reach any file outside `./backend:/app` (sensor/ml), the math of all three models
was reimplemented one-to-one inside `backend/core/ml_explain_models.py` (with the model JSONs copied into
`backend/core/ml_models/`) — no library like `shap`/`xgboost` was added, to stay consistent with the
project's own hand-written-model culture (`core/explain.py`):

- **XGBoost — real Shapley values** (computed by brute force, NOT TreeSHAP — this distinction matters in the
  report/defense): all 2⁷=128 subsets of the 7 features are evaluated one by one and combined with the
  weighted Shapley formula; a feature being "absent" is handled via the tree's own NaN routing. Computed in
  margin (pre-softmax) space, because that's the only space where it's additive.
- **Autoencoder — a full feature-by-feature breakdown of the reconstruction error**: since MSE is already
  the sum of per-feature squares, this is an exact decomposition, not an approximation.
- **LSTM — window sensitivity analysis** (`lstm_window_sensitivity`): each window is swapped in turn for a
  "neutral" window derived from the model's own training mean, and the drop in probability is measured —
  approximate (unlike SHAP, there's no additivity guarantee) but deterministic and library-free. **Important
  limitation**: this analysis only works for events going forward FROM NOW ON — for older events produced
  before the `Event.lstm_sequence` field existed (added via the sensor + `sensor/client.py` + a backend
  `ingest.py` update) it returns a clear "not available" error, never a made-up number.

Access surfaces:
- **CyberGuard tool** (`agent_tools.explain_event_classification`, in both the single-event agent and
  Analyst/Response mode): only uses the event's 7 numeric `FEATURES` values, raw/free-form text fields can
  never leak into the tool result (`test_raw_non_feature_fields_never_reach_the_explanation`).
- **Panel**: if the event detail card has a model verdict (and isn't in demo mode), a **"Why was it
  classified this way?"** button appears (`GET /panel/api/explain/`); clicking it shows the three models'
  contributions with real numbers, as diverging (positive/negative) bars.

### Incident (incident management)

The sensor generates a new event for the same attacker in every 10-second window. These events are grouped
under a single **incident** (`core/incidents.py`): if the same source IP has an open incident, the event is
added to it, otherwise a new one is opened. There is at most one open incident per IP (a partial unique
constraint in the database; simultaneous events converge on a single incident). An incident's level, score,
and attack type follow its highest-risk event.

- Lifecycle: New → Investigating → Confirmed / False positive → Resolved. "New → Investigating" (when the
  agent runs) and closing as "Resolved" from inactivity are automatic; the Confirmed / False positive /
  Resolved decision is only ever made from the panel by an authenticated session with `core.triage_incident` (Centrifugo RPC
  `ids:confirm_incident`, `ids:false_positive_incident`, `ids:resolve_incident`). Confirming doesn't close
  the incident (it stays open, later closed with Resolve); False positive and Resolve are confirmed with two
  clicks. A closed incident cannot be decided on again (409); the decision is written to the audit record
  (`confirm_incident` / `close_incident`) and an inactivity closure never overrides a human decision. It
  doesn't touch actions still awaiting a decision: actions go through a separate approval flow. When an
  incident closes, its events close too: **False positive** sets the events to `Yanlış alarm` (`dismissed`),
  **Resolve** and an inactivity closure set them to `Resolved` (`resolved`); the affected event count is
  stored in the audit record as `events_dismissed` / `events_resolved`, and an event already counted as a
  false positive is left untouched. Confirming doesn't touch events (the incident stays open). A review
  already in the queue doesn't undo these states. The panel shows, on the incident card, who made the
  decision (username or "automatic (inactivity)") and when. Every human decision is written to the audit
  record together with the **triage summary at the moment of the decision** (`detail.triage`: the
  recommendation, score, confidence, evidence codes and weights, the incident's status/event count/risk at
  that moment). This builds up a pair of "evidence known at decision time + human label" (future ML
  training data); an inactivity closure (`system:idle`) never produces a label. The summary carries no free
  text and never goes to the live stream.
- An open incident with `INCIDENT_IDLE_SECONDS` (default 900) elapsed since its last event auto-closes once
  a minute.
- Every agent review is recorded as an `AnalysisRun` (agent name, status, summary, duration). Error text is
  never recorded, only the error type.
- Actions (`Action`) are linked to an incident via the event. Old events stay without an incident, nothing
  breaks.
- "Incident opened / closed" steps are visible in the live stream. Incident and AnalysisRun are listed
  read-only in Admin.
- **The Incidents card in the panel:** open incidents (Open / Pending decision / All toggle); clicking a
  source IP opens the source timeline, "Detail" opens the incident card
  (`GET /panel/api/incident/?id=`): status, event count, first/last seen, highest risk, agent reviews
  (agent, status, note), events and actions. Both the list and the open card update live from the
  `events:incidents` channel. The event's raw `features` field is never in any response; text is only ever
  rendered via `textContent`.

**Step 18 — the "Pending decision" badge and filter:** added because once dozens of incidents pile up in
the panel, it becomes hard to tell which ones are still waiting on a human decision (Approve/False
positive). "Pending decision" = incidents whose status is `new` or `investigating` (i.e. `core/incidents.py:
decide` hasn't been called yet on them) — exactly the same set `export_decisions`/`export_ml_features`
can't see yet. Two pieces, both purely client-side (no new API/endpoint — incidents are already all held
client-side in `incidentsMap`):
1. A small badge (`#inc-pending-badge`) always visible on the "Incidents" tab button, hidden when the count
   is zero.
2. A third quick-filter button next to "Open"/"All" in the Incidents card: "Pending decision" (`#inc-pending`).
The badge and filter are recomputed every time `renderIncidents()` is called (on every incident update from
the live stream) — there's no separate refresh loop. TR/EN translations were added for the "Karar bekleyen"
text (`django.po`) and the "Karar bekleyen incident yok." / inc-sub summary sentence (`djangojs.po`)
(`makemessages -d django` here too copied a fuzzy translation from "Kural ekle" ("Add rule"), fixed by
hand — see the same warning under Step 4).

### Startup check: example and weak secrets

If `SENSOR_API_TOKEN`, `RT_PROXY_SECRET`, `RT_API_KEY`, or `DJANGO_SECRET_KEY` are still at the
"change-me..." value from `.env.example` or shorter than 16 characters, `manage.py check` / `runserver`
raises a warning (`core.W001`); it raises an error (`core.E001`) while `DJANGO_DEBUG=false`, and the app
won't start. The message never prints the secret itself, only its name. A secret left empty produces no
warning: the related endpoint is already closed. To generate one:
`python -c "import secrets; print(secrets.token_urlsafe(32))"`. After changing a secret, run
`docker compose restart backend centrifugo` (the sensor needs the same token too).

### Exporting decision data (for ML)

```
docker compose exec backend python manage.py export_decisions --out /app/kararlar.jsonl
docker compose exec backend python manage.py export_decisions --format csv --out /app/kararlar.csv
```

Each row is one incident decision: the label (`attack` = Confirm, `false_positive` = False positive), the
triage summary at the moment of the decision (recommendation, score, confidence, evidence-code weights; in
the CSV these are the `e_<code>` columns), and an incident summary. Resolve alone doesn't count as a label
(added as `unlabeled` with `--include-unlabeled`). If an incident has more than one labeled decision, the
most recent one wins. The source IP and the deciding user are never written. An inactivity closure never
produces a label. Because `./backend` is mounted into the container, the file appears as
`backend/kararlar.jsonl` (don't add `*.jsonl`/`*.csv` files to git). `--since 2026-11-01` (or a full ISO
instant) only counts decisions after that date; a decision outside the window is never seen at all, so
"the most recent one" is also only evaluated within this window.

**Step 17 — raw feature export for the sensor models:** the `export_decisions` command above exports the
triage/correlation layer's (rule-based risk scoring) evidence codes; it does not include the XGBoost/
Autoencoder/LSTM models' OWN input features (`core/ml_explain_models.py:FEATURES` — n_conns, n_dst_ports,
n_dst_hosts, fail_ratio, mean_duration, mean_bytes, top_port_share). For a possible retraining of the sensor
models, this is a separate command:

```
docker compose exec backend python manage.py export_ml_features --out /app/ml_veri.csv
docker compose exec backend python manage.py export_ml_features --format jsonl --out /app/ml_veri.jsonl
```

Each row is one event: the 7 raw features + the model scores (xgb/ae/lstm) + the MITRE ATT&CK technique ID
(if any) + the label (`attack`/`false_positive`). The labeling logic comes from the **exact same source**
as `export_decisions` (`core/decision_export.py` — kept in one place so the two "which decision counts"
logics never DIVERGE from each other). If not all 7 features are numerically present (an old/incomplete
record) that event is skipped, and the number skipped is printed to stderr — no fabricated value is ever
produced. The same `--since`/`--include-unlabeled` options apply, and the source IP is never written here
either.

**Deliberately NOT done:** this command never retrains/changes any model, it only collects data — the
number of confirmed/false-positive samples that will actually accumulate in a lab environment (likely in
the tens) may be statistically insufficient to meaningfully retrain XGBoost (trained on thousands of
CIC-IDS2017 rows) — so rather than a "live, continuously self-updating" loop, this was left here as data
preparation for a future one-off/controlled experiment (offline retraining + old/new model comparison).
This experiment now exists in `ml/README.md` as ML-13: it takes this command's output (`ml_veri.csv`) as
input and compares the old/new model on the SAME original test set using precision/recall/F1
(`ml/retrain_with_feedback.py`). ML-14 (`ml/README.md`) carried these three numbers into the panel's "Model
evaluation" tab as well (`ml/export_report.py --feedback`), hidden when there's no feedback.

### Incident timeline (the first small piece of the incident report)

```
docker compose exec backend python manage.py export_incident_timeline <incident_id>
docker compose exec backend python manage.py export_incident_timeline <incident_id> --format json
```

Lists the events and actions tied to an incident in chronological order (attack type + ATT&CK technique ID,
risk, status). Produces no new decision, it only merges existing records (`core/incident_report.py`). The
starting point for a full incident report (timeline + recommendation).

`stage_summary(incident)`: lists the distinct attack types seen in the incident in order of first
appearance (the first hint of correlation, e.g. `port_scan -> brute_force`); if there's more than one stage
it's also shown in the command's output. It doesn't say "this is a chain" — it only shows the order; the
interpretation is left to the human/agent.

### Triage (evidence and recommendation)

The **Triage** section in the incident detail card gathers evidence for the question "is this real?"
(`core/triage.py`). Rule-based and deterministic, using only our own data (no external service); the card is
freshly computed every time it's opened, never stored. Each piece of evidence has a weight (positive: toward
attack, negative: toward false positive, 0: informational); the total score produces a **recommendation**
(Likely attack / Likely false positive / Uncertain). The decision is still the human's: the recommendation
never triggers `decide`.

- Identity: a protected IP (a strong false-positive signal), an RFC1918 internal network (weak).
- History: has this same IP turned out to be a false positive before, was "Confirm attack" ever said (from
  the audit record), is it a repeat source.
- Chain: reconnaissance first (a scan, T1046) then a credential attempt (brute force, T1110) suggests an
  attack chain.
- Behavior: failed-connection rate, number of distinct ports/hosts, persistence, low volume; derived only
  from numeric features.
- Model risk and post-block impact (did a new event arrive after the IP was blocked).

`Event.features` and the attack type are considered attacker-controlled: only values converted to numbers
and fixed strings ever enter the output, free text is never carried over. API: the `triage` field in the
incident detail response. External threat intel and the target's auth log (did the attack succeed) are left
for future versions.

### Related incidents and the MITRE chain (correlation, Phase C)

The **Related incidents** section in the incident detail card lists other incidents against the SAME
target from a DIFFERENT source IP that overlap in time (`core/correlation.py:related_incidents`, default
window `CORRELATION_WINDOW_SECONDS=900`s) — a possible signal of coordinated/related attacks, not a
definite decision. Each row has the MITRE ATT&CK technique ID (if any, `core/attck.py`) and a button that
opens the related incident. There's also a **Chain** column: the one known MITRE chain (Discovery →
Credential Access, i.e. a scan followed by a credential attempt) is flagged if it occurred between these two
incidents in the RIGHT order — this is the same logic `core/triage.py` already uses to look for this chain
WITHIN a single incident (same IP), extended here across DIFFERENT IPs. The same function is also exposed as
a CyberGuard tool (`get_related_incidents`). User/session-based correlation is out of scope (the sensor
relies on Zeek-based network-flow visibility, no identity/session data is collected).

### Threat Hunting (Steps 1-2)

Three new read-only query tools in CyberGuard's Analyst mode (`core/hunting.py`): translating natural
language into authorized, parameterized functions — raw SQL is never executed.

- **`first_seen_sources(days=7)`**: returns source IPs FIRST seen within the last `days` days (i.e. this
  IP's EARLIEST incident also falls within the window) — a signal of new attacker infrastructure. A
  previously known IP getting a new incident within the window does NOT count. For each result,
  `incident_count` is this IP's incident count across ALL time.
- **`night_hour_events(start_hour, end_hour, days=7)`**: lists events from within the last `days` days that
  fall within the `[start_hour, end_hour)` range in LOCAL time (`settings.TIME_ZONE`) and that ALREADY
  crossed the threshold and were recorded (if `start_hour > end_hour` the range wraps around midnight, e.g.
  22-06). This is not a new night-time-anomaly MODEL — it only filters existing records by hour.
- **`similar_sources(source_ip, days=30, limit=10)`**: returns other source IPs showing similar attack
  BEHAVIOR to the given source IP. "Similarity" isn't a raw ML distance, it's the sum of three observable
  signals (each component separately readable): the same DOMINANT attack type (+1.0), the Jaccard overlap of
  the targeted host set (+0-1), the same DOMINANT risk level (+0.25). IPs sharing neither at least one
  COMMON target NOR the same dominant attack type are never listed at all (otherwise even two IPs with no
  commonality at all could look "similar" just by risk-level matching).

Scope and deliberate limits: the sensor only records a window as an event if it crosses
`settings.RISK_LOW_THRESHOLD` (see `core/ingest.py`) — a full baseline of "normal" traffic is never kept at
all. So meaningful questions here can only be asked over data that is ALREADY stored (and therefore already
suspicious). Signals like DNS query volume are out of scope: the sensor is based on Zeek `conn.log`, there's
no DNS visibility (that would need a separate sensor layer — see `sensor/zeek_reader.py`'s generic log
reader, in principle possible but it would need new feature extraction/rules/an ingest path).

### Notifications (email)

An email is sent for every **new** action awaiting a human decision (repeated events for the same IP produce
a single action, a single email) and for proposals rejected because of a protected target. The email is
only a notice: it contains no approval link, the decision comes from an authorized session in the panel.
Attacker-controlled fields (the event summary, log excerpts) are never put in the email; the attack type and
target are sanitized.

- If `NOTIFY_EMAIL_TO` is empty, notifications are off. If `EMAIL_HOST` is empty, no email is sent, it's
  written to the worker log instead.
- Gmail: `EMAIL_HOST=smtp.gmail.com`, `EMAIL_PORT=587`, `EMAIL_HOST_USER=<your gmail address>`,
  `EMAIL_HOST_PASSWORD=<app password>`. A normal password won't work; with 2-step verification on, it's
  generated from "App passwords" in your Google account (type it with no spaces).
- An SMTP error doesn't break the main flow: it's logged and `send_notification / failed` is written to the
  audit record.
- Since a protected-target rejection can repeat on every window, no email is sent again for the same target
  within `NOTIFY_REFUSED_COOLDOWN_SECONDS` (default 900s).
- To test your settings (doesn't swallow the error, prints the reason):

```bash
docker compose exec backend python manage.py send_test_email
```

### Trying the pipeline without a sensor

```bash
# A normal attacker IP: the agent proposes a block, waits for approval at the advise stage
docker compose exec backend python manage.py emit_test_event --ip 203.0.113.7 --risk 0.92
# A protected IP: the action is REFUSED, visible in the audit record
docker compose exec backend python manage.py emit_test_event --ip 192.168.56.10 --risk 0.95
```

Check Event, Action, and AuditLog in Admin. Set `AUTO_REMEDIATION_MODE=dry_run` and restart with
`docker compose up -d` and you'll see the same event get an automatic "dry run" instead.

### Tests

```bash
cd backend
pip install -r requirements.txt
python manage.py test --settings=config.settings_test   # 1090 tests (3 skipped), no Postgres needed
```

Sensor side: `cd sensor && python3 -m pytest -q` (199 tests).

Tests for concurrent-proposal and incident races (`core/tests_concurrency.py`, 3 tests) only run on
PostgreSQL, skipped on sqlite: `docker compose exec backend python manage.py test core.tests_concurrency`.

## Verified and not yet verified

Tried end-to-end with a real Centrifugo 6.9.7 + PostgreSQL + Procrastinate worker + Chromium: the
connect/subscribe/rpc proxy secrets, Cookie propagation on the refresh proxy and a revoked session closing
its connection, the live event/action stream, approve/reject/rollback, a protected IP's rejection, and
attacker-controlled text (HTML/script) having no effect.

**Real firewall, verified end-to-end in the lab (24 December 2026).** `RealFirewallBackend` plus the
narrow-privilege `firewall_executor/` service (details: the README in that directory), with the lab running
(`docker compose --profile lab-firewall up -d firewall-executor`, `FIREWALL_BACKEND=core.firewall.RealFirewallBackend`):

| Step | Attacker 10.77.0.20 → target 10.77.0.10 | Normal 10.77.0.30 → target |
|---|---|---|
| Before the block | `nmap -p 22`: `open` | — |
| Block (straight through the backend) | `iptables`: `DROP 10.77.0.20 /* ids-real-firewall-backend */`; `nmap`: `filtered`; ping 100% loss | ping 0% loss |
| Block removed | no rule; `nmap`: `open` | — |
| End to end: Hydra SSH attack → Zeek → sensor → agent proposal → human approval in the panel | rule added; `nmap`: `filtered` | — |
| "Roll back" in the panel | rule removed; `nmap`: `open` | — |

A gap found while verifying: the official `zeek/zeek` image has no `iptables`, so the real block could never
have been applied before; the lab now builds Zeek from `lab/zeek/Dockerfile` (official image + iptables).
The criterion is the target's response, not Zeek: Zeek captures packets before iptables, so it still sees
attempts after a block (as unanswered `S0` connections). Limitation: `docker.sock` gives this service broad
rights on the host (a deliberate trade-off; production would need a separate host or an RBAC boundary). The
real network traffic and model side has also been tried: the lab (`lab/`: an isolated network, a target, an
nmap/Hydra attacker, normal traffic, Zeek) was run, the first measurement was taken on 17 November 2026,
XGBoost and the autoencoder were externally verified with lab windows (ML-4), and on 25 November 2026 the
rule+model badges were verified in real time on a live Zeek stream with `--follow --model`.

## Next steps

1. **Done:** The lab (an isolated Docker network, Zeek, `conn.log` → feature extraction →
   `POST /api/events/`, first measurement 17 November 2026) and sensor Stages 1-8 (rule-based score,
   XGBoost, Autoencoder, LSTM — all four externally verified with real lab traffic). The skeleton and setup
   steps are in [`lab/README.md`](lab/README.md); the sensor stages are in [`sensor/README.md`](sensor/README.md).
   The sensor can follow `conn.log` live with `--follow`.
2. **Done:** The Claude agent (`core/agent.py:ClaudeAgent`, Anthropic SDK, tool calling) — alongside the
   read-only query tools (`get_event`, `get_incident`, `get_incident_timeline`, `get_source_history`,
   `get_open_incidents`, `lookup_cve`, `explain_event_classification`) it also has `propose_action`.
   Selected via `AGENT_BACKEND=core.agent.ClaudeAgent`; the default is still `RuleAgent` (to be changed
   after more observation).
3. **Done:** The Cyber Digital Twin — the network map, predicted impact before approving a proposal, the
   lateral-movement scenario (see the section above).
4. **Done:** Explainable AI (XAI) — XGBoost Shapley values, the Autoencoder error breakdown, LSTM window
   sensitivity, the CyberGuard explanation tool, and the panel view (see the section above).
5. **Done (24 December 2026):** The real firewall backend — `RealFirewallBackend` plus the
   `firewall_executor/` service — verified end-to-end in the lab with a controlled attack (the "traffic stops
   after a block" criterion; see the "Verified" table above).
