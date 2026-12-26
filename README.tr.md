<div align="right">
  <a href="README.md" title="English"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/brand/pill-en-idle-dark.svg"><img src="docs/brand/pill-en-idle-light.svg" alt="English" height="30"></picture></a> <a href="README.tr.md" title="Türkçe"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/brand/pill-tr-active-dark.svg"><img src="docs/brand/pill-tr-active-light.svg" alt="Türkçe" height="30"></picture></a>
</div>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/cyberguard-logo-dark.svg">
  <img src="docs/brand/cyberguard-logo-light.svg" alt="CyberGuard" width="280">
</picture>

# Yapay Zeka Destekli Siber Saldırı Tespit ve Müdahale Sistemi

Bitirme projesi çekirdeği: canlı trafik izleme, model tabanlı risk skoru, olay kuyruğu,
agent ile inceleme, **kademeli ve geri alınabilir** müdahale, gerçek zamanlı panel.
Saldırı testleri yalnızca **kendi izole lab ağında** yapılır.

## Gerçek bir saldırı, baştan sona

Bir lab hedefine SSH kaba kuvvet saldırısı: ilk taramadan engelin devreye girmesine ve geri alınmasına kadar — tespit, ajanın önerisi ve bir insanın onayı dahil. Saldırı başladıktan en geç 98 saniye sonra hedef saldırgana yanıt vermiyor.

![Gerçek bir saldırı baştan sona, animasyon](docs/screenshots/real-attack-tr.gif)

## Ekran görüntüleri

Her ekran açık ve koyu temada; arayüz Türkçe/İngilizce arasında geçiş yapar.

| Ekran | Açık tema | Koyu tema |
| --- | --- | --- |
| **Açılış sayfası** — ürünü tanıtan herkese açık sayfa | ![Açılış, açık tema](docs/screenshots/landing-tr-light.webp) | ![Açılış, koyu tema](docs/screenshots/landing-tr-dark.webp) |
| **Giriş** — davetle açılan hesap, isteğe bağlı iki adımlı doğrulama | ![Giriş, açık tema](docs/screenshots/login-tr-light.webp) | ![Giriş, koyu tema](docs/screenshots/login-tr-dark.webp) |
| **Canlı görünüm** — gerçek zamanlı olay akışı, yerel ağ şeması, bekleyen kararlar | ![Canlı görünüm, açık tema](docs/screenshots/live-tr-light.webp) | ![Canlı görünüm, koyu tema](docs/screenshots/live-tr-dark.webp) |
| **CyberFocus AI** — panelin canlı verisini okur; Müdahale modunda eylem önerir, her öneri onay bekler | ![CyberFocus AI, açık tema](docs/screenshots/cyberfocus-tr-light.webp) | ![CyberFocus AI, koyu tema](docs/screenshots/cyberfocus-tr-dark.webp) |
| **Incident ayrıntısı** — triage, MITRE ATT&CK yaşam döngüsü, analist notları | ![Incident, açık tema](docs/screenshots/incident-tr-light.webp) | ![Incident, koyu tema](docs/screenshots/incident-tr-dark.webp) |
| **Analizler** — tepki süreleri (tespit / öneri / karar) ve trafik grafikleri | ![Analizler, açık tema](docs/screenshots/analytics-tr-light.webp) | ![Analizler, koyu tema](docs/screenshots/analytics-tr-dark.webp) |
| **Model değerlendirmesi** — XGBoost ile kural tabanlı tespitin karşılaştırması | ![Model değerlendirmesi, açık tema](docs/screenshots/ml-tr-light.webp) | ![Model değerlendirmesi, koyu tema](docs/screenshots/ml-tr-dark.webp) |
| **Varlık yönetimi** — cihaz envanteri, kritiklik, CISA KEV/EPSS'ten canlı CVE | ![Varlık yönetimi, açık tema](docs/screenshots/assets-tr-light.webp) | ![Varlık yönetimi, koyu tema](docs/screenshots/assets-tr-dark.webp) |
| **Saldırı tekrarı** — kayıtlı lab trafiğini panelden yeniden oynatma | ![Saldırı tekrarı, açık tema](docs/screenshots/tools-tr-light.webp) | ![Saldırı tekrarı, koyu tema](docs/screenshots/tools-tr-dark.webp) |

> Görsellerdeki IP'ler belgelemeye ayrılmış test aralıklarından (`198.51.100.0/24`, `203.0.113.0/24`), veriler ise izole lab koşularından gelir.

## Ağ simülatörü (what-if)

Bir müdahale uygulanmadan önce Senaryo Laboratuvarı, etkisini ağ topolojisi üzerinde **hiçbir şeyi değiştirmeden** hesaplar: bir cihaz izole edilirse ne kırılır, saldırgan nereye sıçrayabilir, bir firewall değişikliği neyi açar/kapatır. Operasyonel risk puanıyla güvenlik kazancını yan yana verir. Aşağıdaki koşu, örnek veriyle sandbox modundadır.

![What-if ağ simülatörü bir senaryo çalıştırırken](docs/screenshots/scenario-lab-tr.gif)

> GitHub README'de canlı kod çalıştıramaz, bu yüzden bu bir kayıttır. Simülatörün kendisi panelde etkileşimlidir.

## Tanıtım sayfası

Ürünü herkese açık bir sayfa tanıtır. Birkaç bölümü:

**Tespitten karara, dört adım**

![Dört adım: gözlemle, puanla, incele, karar ver](docs/screenshots/how-tr.webp)

**Ajan önerir, siz karar verirsiniz**

![Ajan bir eylem önerir, bir insan onaylar](docs/screenshots/decision-tr.webp)

**Kuralları kod koyar, ajan değil**

![Güvenlik modeli: yalnızca kaynakta engelleme, RBAC, denetim kaydı, prompt injection korumaları](docs/screenshots/security-tr.webp)

## Mimari

```
[Saldırgan VM] ──test saldırısı──▶ [Hedef VM] ──ayna trafik──▶ [Sensör VM: Zeek]
                                                                    │ conn.log
                                                                    ▼
                                        [Özellik çıkarma + modeller: XGBoost + Autoencoder (+ LSTM)]
                                                                    │ risk skoru >= eşik
                                                                    ▼  POST /api/events/
┌────────────────────────────── backend (Django) ──────────────────────────────┐
│ ingest ─▶ Event + denetim kaydı ─▶ Procrastinate görevi (Postgres kuyruğu)    │
│                                          │                                    │
│                              worker: agent.investigate(event)                 │
│                                          │ propose_action                     │
│                              core.actions (politika katmanı)                  │
│        korumalı IP · kademe · TTL · onay · geri alma · denetim kaydı          │
└───────────────┬───────────────────────────────────────────────▲───────────────┘
                │ yayın (HTTP API, X-API-Key)                   │ proxy: connect/refresh/
                ▼                                               │ subscribe/rpc (ortak sır)
          [Centrifugo] ◀──────── WebSocket ────────▶ [Panel (rollü oturum, cookie)]
```

## Teknoloji

| Katman | Seçim |
|---|---|
| Trafik görünürlüğü | Zeek (`conn.log`) |
| Modeller | XGBoost (bilinen saldırılar) + Autoencoder (normalden sapma / anomali) + LSTM (en son) |
| Backend | Django 6.1.3 (güvenlik düzeltmeli sürüm, `requirements.txt` içinde `>=6.1.3,<6.2`), PostgreSQL 17 |
| Kuyruk | Procrastinate (Postgres üzerinde, Django entegrasyonu) |
| Gerçek zamanlı | Centrifugo v6, **proxy ile kimlik doğrulama** (JWT yok) |
| Agent | `core/agent.py` arayüzü; varsayılan `AGENT_BACKEND` hâlâ `RuleAgent`, ama `core.agent.ClaudeAgent` (Anthropic SDK, araç çağırma) ortam değişkeniyle seçilebilir hale geldi |
| Çalıştırma | Docker Compose |

## Güvenlik kuralları (kodda, agent'ın erişemediği yerde)

- **Korumalı IP/host listesi** (`PROTECTED_IPS`, `PROTECTED_HOSTS`): hem önerirken hem uygularken
  kontrol edilir, ayrıştırılamayan IP korumalı sayılır, reddedilen denemeler denetim kaydına yazılır.
  Başlangıçta `manage.py check` geçersiz girdiyi hata sayar; `dry_run`/`enforce` kademesinde liste
  boşsa uyarı verir (DEBUG kapalıyken hata).
- **Engel hedefi = olayın kaynak IP'si:** `block_ip` yalnızca olayın `source_ip` adresine önerilebilir.
  Başka bir adres (log metnine gömülmüş bir IP, NAT arkasındaki komşu) eylem kaydı oluşturmadan reddedilir
  ve denetim kaydına yazılır.
- **Kademe** (`AUTO_REMEDIATION_MODE`): `advise` (hepsi onay bekler) → `dry_run` → `enforce`.
  Host izolasyonu ve yapılandırma düzeltmesi her kademede insan onayı ister. Kademe `.env`'den başlar;
  Yönetici rolü paneldeki "Kademe" düğmesinden değiştirebilir (`core/remediation_mode.py`): seçim
  veritabanına yazılır ve `.env`'nin üstüne geçer, kim/neyden neye/neden denetim kaydına düşer.
  `enforce`'a geçmek şifreyi yeniden ister (yanlış şifre giriş deneme sınırına sayılır) ve
  `PROTECTED_IPS` boşken mümkün değildir. `AUTO_REMEDIATION_PANEL_MAX` panelden seçilebilecek en yüksek
  kademeyi sınırlar (ör. `dry_run` yapılırsa `enforce` yalnızca sunucu ayarıyla açılır). Diğer roller
  düğmeye tıklayınca yalnızca açıklamayı görür. Testler: `core/tests_remediation_mode.py`.
- **Geri alınabilirlik:** her IP engeli TTL'li; süre dolunca `expire_actions` (dakikada bir) kaldırır.
  Onay bekleyen eylemler `APPROVAL_TTL_SECONDS` sonra düşer. Elle geri alma RPC'si var.
- **Onay kararı agent'tan gelmez:** Centrifugo RPC → doğrulanmış ve rolü bu karara yetkili kullanıcı
  (eylem için `core.decide_action`, incident için `core.triage_incident`; aşağıdaki rol tablosuna bkz.).
- **Rol tabanlı erişim (RBAC, `core/rbac.py`):** paneli artık `is_staff` değil roller açar; `is_staff`
  yalnızca Django'nun kendi anlamında kalır (/admin/'e girebilmek). Beş rol, SOC personalarından
  (Tier-1 analist, Tier-2 müdahale, güvenlik mühendisi) uyarlandı:

  | Rol | Görüntüleme | Incident kararı | Eylem kararı + CyberGuard Müdahale | Envanter/firewall kuralı | Senaryo kaydı | Kullanıcı yönetimi |
  |---|---|---|---|---|---|---|
  | Viewer (Görüntüleyici) | ✓ | | | | | |
  | Analyst (Analist) | ✓ | ✓ | | | ✓ | |
  | Responder (Müdahale sorumlusu) | ✓ | ✓ | ✓ | | ✓ | |
  | Security Engineer (Güvenlik mühendisi) | ✓ | | | ✓ | ✓ | |
  | Administrator (Yönetici) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |

  Güvenlik mühendisi eylem onaylamaz (görev ayrılığı: kuralı yazan, müdahaleyi onaylayan değil).
  Denetim her zaman sunucuda yapılır — panel uç noktaları, Centrifugo RPC ve ayrıca `core.actions`/
  `core.incidents` içinde ikinci kez; paneldeki yetkisiz düğmelerin gizlenmesi yalnızca kolaylıktır.
  Yetkisiz yazma ve karar denemeleri denetim kaydına `permission_denied` olarak düşer. Rolü olmayan
  hesap giriş yapamaz ve hata mesajı yanlış parolayla AYNIDIR (hesabın var olduğu sızdırılmaz).
  Güncelleme öncesi var olan staff kullanıcılar, panel yetkilerini kaybetmesinler diye migration'da
  Analyst + Responder + Security Engineer rollerine eklenir (süper kullanıcılar zaten tüm izinlere sahip).
  Rol atamak için admin panelindeki Gruplar ya da
  `docker compose exec backend python manage.py set_role <kullanıcı> <viewer|analyst|responder|engineer|admin>`
  (`--list` mevcut rolleri gösterir; `admin` rolü `is_staff`'ı da açar, diğerleri kapatır).
- **Giriş deneme sınırı** (`core/login_throttle.py`): aynı hesap adına 15 dakika içinde 5 başarısız
  denemeden sonra o hesap adı 15 dakika kilitlenir; aynı IP'den 30 başarısız deneme o IP'yi kilitler
  (`LOGIN_MAX_FAILURES`, `LOGIN_MAX_FAILURES_PER_IP`, `LOGIN_LOCKOUT_SECONDS`). Kilit sürerken parola hiç
  denetlenmez (doğru parola da reddedilir, yanıt 429). Kilit, hesap var olsun olmasın aynı davranır ve
  hata mesajları genel kalır, yani hesabın varlığı sızmaz. Başarılı giriş o hesabın sayacını sıfırlar.
  Kullanıcı adı veritabanına açık metin yazılmaz (anahtarlı özet), çünkü kullanıcı adı kutusuna yanlışlıkla
  yazılmış bir parola kayıtta kalmamalı. Başarılı/başarısız/kilitli girişler denetim kaydına
  (`login_succeeded`, `login_failed`, `login_locked`) düşer; hesap adı yalnızca var olan bir hesapsa
  yazılır. `X-Forwarded-For`'a güvenilmez. **Bilinen ödünleşim:** hesap kilidi, bir saldırganın belirli
  bir hesabı geçici olarak kilitlemesine izin verir; Docker Desktop'ta tüm istemciler aynı ağ geçidi
  IP'siyle görünebildiğinden IP sınırı orada fiilen genel bir sınıra dönüşür. Bunu dengelemek için iki
  adımlı doğrulama var (aşağıda, yönetici zorunlu kılabilir). Kurum hesabıyla giriş (OIDC ile SSO: Microsoft
  Entra ID, Google, Keycloak) planlanan sonraki adım; şu an yok.
  Bir kilidi süresi dolmadan açmak için Admin → Failed logins kayıtlarını silmek yeterli.
- **Tanıtım ve giriş ayrı sayfalar:** `/` ürünü anlatan tanıtım sayfası, `/login/` yalnızca oturum açma
  formu. Kendi kendine kayıt yok: bir güvenlik paneline herkesin hesap açabilmesi açık olurdu, hesapları
  ve rolleri yönetici açar. Bir şirkete kurulumda `.env` içinde `SITE_LANDING_ENABLED=false` yapılması
  önerilir: `/` doğrudan `/login/`'e gider ve giriş adresine ulaşan biri modelleri, rolleri ve güvenlik
  kurallarını anlatan sayfayı görmez (test: `LandingAndSignInSplitTests`). İki sayfa aynı şablonu
  (`website/base.html`) ve stil dosyasını (`website/site.css`) paylaşır.
- **Davetle hesap açma** (`core/invitations.py`, `/invite/<belirteç>/`): yönetici (Administrator rolü)
  Admin → Davetler → Ekle'den e-posta ve rol seçer ya da
  `docker compose exec backend python manage.py invite ayse@sirket.com analyst` çalıştırır. Tek
  kullanımlık, varsayılan 72 saat geçerli bir bağlantı oluşur (`INVITE_TTL_HOURS`); `EMAIL_HOST`
  ayarlıysa e-postayla gider, değilse yöneticiye bir kez gösterilir ve elle iletilir. Kişi bağlantıyı
  açıp kullanıcı adını ve şifresini kendisi belirler, hesap o rolle açılır; yönetici şifreyi hiç görmez.
  Veritabanında belirtecin yalnızca SHA-256 özeti durur. Hatalı, süresi dolmuş, kullanılmış ve iptal
  edilmiş bağlantılar aynı yanıtı verir; kabul veritabanı kilidiyle yapılır (bağlantı iki kez
  kullanılamaz); sayfa `Referrer-Policy: same-origin` ile gelir (belirteç dış sitelere Referer'la
  gitmez; `no-referrer` tarayıcının Origin'i "null" göndermesine ve CSRF reddine yol açıyordu).
  Davetler silinmez, iptal edilir (Admin'de "Seçili bekleyen davetleri iptal et" ya da
  `invite --revoke <e-posta>`); oluşturma, kabul ve iptal denetim kaydına düşer. Şifre kuralları: en az
  12 karakter, yalnızca rakam olamaz, kullanıcı adına/e-postaya benzeyemez, çok bilinen şifrelerden
  olamaz (`AUTH_PASSWORD_VALIDATORS`). Testler: `core/tests_invitations.py`.
- **Şifremi unuttum** (`core/password_reset.py`, `/password-reset/`): giriş sayfasındaki bağlantıdan
  e-posta adresi istenir; hesap var olsun olmasın AYNI yanıt verilir ("bu adrese bağlı bir hesap varsa
  bağlantı gelir"). E-posta isteğin içinde değil arka plan görevinde (`send_password_reset_email`,
  `mail` kuyruğu) gönderilir: yanıt her durumda aynı işi yapar, süresinden hesabın varlığı çıkarılamaz.
  Bağlantı Django'nun belirteciyle kurulur (veritabanında saklanmaz; şifre değişince ya da oturum
  açılınca geçersiz olur; `PASSWORD_RESET_TIMEOUT`, varsayılan 1 saat) ve adresi Host başlığından değil
  `PANEL_BASE_URL`'den alır (sahte Host başlığıyla saldırganın sitesine giden bir bağlantı e-postaya
  yazdırılamaz). İstek sınırı: aynı e-postaya saatte 3, aynı IP'den saatte 10 (`PASSWORD_RESET_MAX_PER_EMAIL`,
  `PASSWORD_RESET_MAX_PER_IP`); sınır aşılınca yanıt yine aynı, yalnızca e-posta gitmez. E-posta adresi
  açık metin saklanmaz (HMAC özeti) ve denetim kaydına yazılmaz. Şifre değişince o hesabın giriş kilidi
  kalkar ve başka cihazlardaki oturumlar kapanır. `EMAIL_HOST` ayarlı değilse sayfa yöneticiye yönlendirir;
  yönetici `docker compose exec backend python manage.py password_reset_link <kullanıcı>` ile tek
  kullanımlık bağlantı üretip kişiye iletir. Testler: `core/tests_password_reset.py`.
- **İki adımlı doğrulama** (`core/two_factor.py`, `/account/security/`, `/login/2fa/`): panelin üst
  çubuğundaki "Hesap" bağlantısından açılır; telefondaki doğrulama uygulamasıyla (Google/Microsoft
  Authenticator, 1Password, Bitwarden; TOTP, RFC 6238, 30 sn, 6 hane) QR kod okutulur, şifre ve ilk kod
  girilince açılır ve 10 tek kullanımlık kurtarma kodu bir kez gösterilir (yalnızca SHA-256 özetleri
  saklanır). Açıkken şifre doğru olsa bile oturum açılmaz; 5 dakika içinde kod istenir. Yanlış kodlar
  giriş deneme sınırına sayılır (aynı kilit); kabul edilen kod bir daha kullanılamaz (tekrar saldırısına
  karşı). Kod üretimi standart kütüphaneyle yapılır; QR kod sunucuda `segno` ile SVG olarak üretilir
  (dış servis yok). Gizli anahtar, django-otp gibi yaygın uygulamalardaki gibi veritabanında düz durur
  (kodu doğrulamak için sunucunun okuyabilmesi gerekir). `TWO_FACTOR_REQUIRED_ROLES=Administrator`
  yapılırsa o roldeki biri açana kadar yalnızca Hesap güvenliği sayfasını kullanabilir. Telefonunu ve
  kodlarını kaybeden kullanıcı için yönetici Admin → İki adımlı doğrulama kaydını siler ya da
  `docker compose exec backend python manage.py two_factor_reset <kullanıcı>` çalıştırır. Aynı sayfada
  şifre değiştirme ve oturumu kapatma da var (panelin üst çubuğunda da "Çıkış"). **Django'nun kendi
  `/admin/login/` formu kapatıldı:** şifreden sonra doğrudan oturum açtığı için deneme sınırını ve iki
  adımlı doğrulamayı atlıyordu; yönetim girişi artık `/login/?next=/admin/` üzerinden geçer (dönüş adresi
  yalnızca `/panel/` ya da `/admin/` olabilir). Testler: `core/tests_two_factor.py`.
- **Giriş sayfası (`/login/`):** hata mesajı alanlara bağlı (`aria-describedby`/`aria-invalid`), Caps Lock
  uyarısı, çift gönderimi önleyen yükleniyor durumu, en az 24 px tıklama hedefleri (WCAG 2.2), birleşik
  (iki satırlı) kayan etiketli form. Açık/koyu tema düğmesi panelle aynı ayarı (`localStorage`'da
  `soc-theme`) kullanır, yani seçilen tema panelde de geçerli olur; dil de Django'nun dil çereziyle panele
  taşınır (test: `LoginCarriesPreferencesTests`).
- **Tanıtım sayfası (`/`):** ortada başlık ve "Oturum aç" düğmesi; altında CSS ile çizilmiş bir dizüstü
  ekranında panel turu (Canlı görünüm, Müdahale merkezi, Model değerlendirmesi; ikonlu, kutulu sekmelerle
  seçilir; 6 sn'de bir geçer, fare ekranın üstündeyken bekler, bir sekmeye tıklanınca kendiliğinden
  ilerlemeyi bırakır, oynat/duraklat düğmesiyle durdurulup yeniden başlatılır, hareket azaltma tercihinde
  kendiliğinden başlamaz); aşağı kaydırınca dört özet kartı (tespit süresi, modeller, roller, ayardan
  okunan engel süresi), dört adımda nasıl çalıştığı, örnek bir onay kartıyla insan onayı, platform
  yetenekleri, güvenlik modeli ve rol tablosu. Tur görselleri dil ve temaya göre değişir (3 görünüm × 2 dil
  × 2 tema = 12 dosya).
- **Ortak görünüm:** ölçüler Apple'ın sitesinden alınan değerlere göre ayarlandı (17 px gövde, hafif negatif
  harf aralığı, 44 px yarı saydam üst çubuk, hap düğmeler). Font (Inter, SIL OFL lisanslı,
  `core/website_assets/INTER-LICENSE.txt`) ve görseller dış CDN'den değil `core/website_assets/` altından,
  beyaz listeli `/site/<ad>` uç noktasıyla servis edilir (CSP: `font-src 'self'`, `img-src 'self'`).
  **Tanıtım sayfası herkese açık olduğu için görseller (`panel-<görünüm>-<dil>-<tema>.webp`) gerçek lab
  verisi değil, yalnızca dokümantasyon IP aralıkları (203.0.113.0/24, 198.51.100.0/24, 192.0.2.0/24)
  içeren yapay olaylarla çekilmiş panel ekranlarıdır.**
- **Prompt injection:** `Event.features` ve `summary` saldırgan kontrolünde olabilir; agent'a veri
  olarak verilmeli. Serbest komut yok, `config_fix` yalnızca izin listesindeki düzeltmeleri kabul eder.
- Proxy uç noktaları ortak sır ister; sır tanımlı değilse hepsi kapalıdır. Sensör girişi Bearer token ister.
- **Bilinen kötü IP ipucu** (`THREAT_INTEL_BAD_IPS`): statik, çevrimdışı bir liste; eşleşirse onay
  kartında ek bir uyarı satırı, incident listesinde de bir rozet gösterir ama hiçbir eylemi engellemez
  ya da otomatik onaylamaz (karar yine politika katmanında).
  Elle toplanmış bir IP/CIDR listesini bu formata çevirmek için:
  `docker compose exec backend python manage.py normalize_threat_intel_ips "1.2.3.4, 5.6.7.0/24"`
  (ya da argümansız çağırıp stdin'den yapıştırarak). Geçersiz girdileri uyarı olarak eler, tekrarları
  siler, sırayı korur ve `.env`'e yapıştırılacak hazır `THREAT_INTEL_BAD_IPS=...` satırını yazdırır;
  hiçbir dosyaya kendisi yazmaz.
- **Canlı tehdit istihbaratı beslemesi** (`core/threat_feeds.py`): CISA KEV (aktif istismar edilen
  CVE'ler), FIRST.org EPSS (yalnızca KEV'deki CVE'ler için istismar olasılığı — tüm EPSS kataloğu
  değil) ve abuse.ch Feodo Tracker (botnet C2 IP'leri) günde bir çekilip veritabanına yazılır
  (procrastinate periyodik görevi `tasks.refresh_threat_intel_feeds`, `03:17 UTC`; elle çalıştırmak
  için `docker compose exec backend python manage.py refresh_threat_intel`). Her kaynağın
  ayrıştırması (`parse_kev`, `parse_epss`, `parse_feodo_csv`) ağ çağrısından ayrı, saf fonksiyon;
  testler gerçek ağa hiç çıkmaz, sabit (fixture) metinle çalışır. Feodo Tracker'daki IP'ler
  `is_known_bad_ip`'e (elle girilen statik listenin yanına) otomatik eklenir; KEV/EPSS için ajana
  `agent_tools.lookup_cve(cve_id)` salt okunur aracı eklendi. Canlı alarm yolunda (sensör → olay →
  ajan) bu modüle ya da dış ağa hiçbir çağrı yoktur; yalnızca günlük görev dış ağa çıkar.
- **MITRE ATT&CK etiketi** (`core/attck.py`): saldırı türünden statik bir teknik kimliğine bakar
  (`port_scan` → T1046, `brute_force` → T1110); panelde saldırı türünün yanında (incident listesi dahil)
  parantez içinde gösterilir. Yalnızca bilgilendirici; korelasyon katmanının ilk küçük parçası.
  **Adım 16:** bu eşleme `realtime.event_payload`/`incident_payload` üzerinden `agent_tools.get_event`/
  `get_incident`/`get_open_incidents`/`search_incident_history` ile zaten ajana (hem ClaudeAgent hem
  CyberGuard copilot, aynı araçları paylaşıyorlar) gidiyordu — eksik olan, ClaudeAgent'ın bir olayı
  incelemeye BAŞLARKEN gördüğü ilk `<olay_verisi>` bloğuydu (`agent.py:_event_data_block`, kendi
  payload'ını ayrı kuruyor) ve `get_security_report` aracının `top_attack_types` özetiydi: ikisi de
  eşlemeyi taşımıyordu, tutarsızlık yaratıyordu. İkisine de `attck_for(...)` eklendi; ayrıca
  `RuleAgent`'ın (LLM çökerse düşülen kural-tabanlı yedek) özet metnine de bilinen türlerde
  `"port_scan (T1046) şüphesi..."` gibi kısa bir ek eklendi. Davranışı/kararı etkilemez, yalnızca
  ajanın zaten insan analiste gösterilen bilgiyi kendi muhakemesinde de görmesini sağlar.

## Çalıştırma

```bash
cp .env.example .env          # tüm "degistir-beni" değerlerini değiştir
docker compose up --build
docker compose exec backend python manage.py createsuperuser   # süper kullanıcı = tüm roller
docker compose exec backend python manage.py invite ayse@sirket.com analyst   # davetle hesap aç
docker compose exec backend python manage.py set_role ayse analyst   # var olan bir hesabın rolünü değiştir
```

- **Canlı panel:** http://localhost:8000/panel/ (panel rolü olan kullanıcılar; giriş http://localhost:8000/login/)
- Django admin: http://localhost:8000/admin/ (olaylar, eylemler, **denetim kaydı**)
- Centrifugo: ws://localhost:8001/connection/websocket (panel `localhost:8000` üzerinden bağlanmalı,
  çerez aynı host'ta paylaşılır; `allowed_origins` `centrifugo/config.json` içinde)
- Portlar varsayılan olarak yalnızca bu bilgisayara açılır (`BIND_ADDRESS=127.0.0.1`); aynı ağdaki başka
  bir cihazdan açmak için `.env`'de `BIND_ADDRESS=0.0.0.0` yap (o zaman ağdaki herkes giriş sayfasına ulaşır).
- `.env.example` olay incelemesini yapay zekâ ajanıyla açar (`AGENT_BACKEND=core.agent.ClaudeAgent`); hiçbir
  API anahtarı yoksa ajan kurulamaz ve inceleme kural tabanlı RuleAgent ile sürer (logda uyarı yazar).
- Paneldeki "Canlı akış" yalnızca tespit-müdahale hattının adımlarını (sensör, kuyruk, ajan, politika, eylem,
  karar, incident, kademe değişikliği) gösterir; giriş, 2FA, parola ve sohbet gibi hesap olayları yayınlanmaz,
  yalnızca denetim kaydında (Yönetim) kalır.

### Panel

Tek sayfa, Django'dan servis edilir. Açılınca son olaylar/eylemler yüklenir, sonrası Centrifugo
üzerinden canlı akar (yenileme gerekmez).

**Sekmeler (Aralık 2026):** Üst çubukta marka, bağlantı durumu, müdahale kademesi, dil, tema,
kullanıcı, Hesap ve Çıkış var. Altında 8 sekme: Canlı görünüm, Olaylar, Incident'ler, Müdahaleler,
Analizler, Model değerlendirmesi, Varlıklar, Araçlar. Önceden 13 sekme vardı; şöyle toplandı:
  - **Araçlar:** Senaryolar (What-If), Zeek log ve Saldırı tekrarı burada, küçük bir alt menüyle seçilir.
  - **Analizler:** MITRE ATT&CK kapsaması grafiklerin altında; ayrı sekme değil.
  - **Kaynak ayrıntısı:** sekme değil; bir IP'ye tıklayınca açılır. "Geri" (ya da Esc) gelinen sekmeye
    döndürür. Bu sırada sekme çubuğunda gelinen sekme seçili görünür.
  - **"Tüm kayıtlar"** kaldırıldı.

Görsel dil apple.com'un teknik özellikler sayfasından ölçülerek alındı (tek ince çizgi, metin
renginde seçili sekme çizgisi, kutu ve hap yok). Sekmelerin içi de aynı dilde: her bölümün adı solda
(21 px), içeriği sağda; bölümler arasında tek ince çizgi; sayılar kutusuz bir satırda; tablolar ince
çizgili; düğmeler hap biçimli, tek dolu düğme asıl eylem; renkler apple.com'daki gri tonlar (koyu
temada siyah, açık temada beyaz zemin). Bunların hepsi `panel.html` içindeki CSS'te; HTML yapısı ve
JavaScript neredeyse hiç değişmedi, yalnızca üstteki genel sayılar artık sadece Canlı görünümde.
Canlı görünümün başlığı durumu söyler ("3 öneri kararını bekliyor.", altında "Son olay 2 dakika önce · hedef
web-01"); veri geldikçe ve 30 sn'de bir güncellenir. Haritanın içindeki etiketler cümle düzeninde.
Senaryolar'da senaryo seçimi açılır liste yerine altı kart (radiogroup, ok tuşlarıyla gezilir).
Tema seçimi üst çubukta düz yazılı küçük bir menü (Sistem / Koyu / Açık). Panelde ve tanıtım
sayfalarında, bir ekran boyu aşağı inince sağ altta bir "başa dön" düğmesi belirir. Giriş sayfasındaki
laptop turunun 12 görseli de bu yeni panelden yeniden çekildi.

**Tanıtım sayfasında "Gerçek bir saldırı" bölümü.** 24 Aralık 2026 lab doğrulamasının kayıtlarından
(`lab/data/runs.jsonl`, `ssh.log`, `conn.log`): Hydra başladıktan 0,6 sn sonra Zeek ilk bağlantıları görür,
48. saniyede ikinci dalga gelir, engel 70. ile 98. saniye arasında devreye girer (sensör → ajan önerisi →
insan onayı), 98. saniyeden sonraki 34 bağlantı denemesinin hiçbiri yanıt almaz, 237. saniyede panelden geri
alınınca hedef yeniden yanıt verir. Bölüm ekrana gelince bir kez kendiliğinden oynar; oynat/duraklat
düğmesi, sürüklenebilir zaman kaydırıcısı ve tıklanabilir adımlarla elle gezilir. Sayfanın temasını izler.
Her nokta conn.log'daki bir bağlantı.
Sensör, ajan ve onayın kendi saatleri veritabanında, bu dosyalarda yok; bu yüzden bölüm yalnızca "en geç 98
saniye" der. Hareket azaltma tercihinde kendiliğinden oynamaz, son durum gösterilir; JS yoksa her şey düz görünür.
Testler: `core/tests_landing_attack.py`.

**Yerine oturan dizüstü ve büyüteç.** Tanıtım sayfasının en üstünde dizüstü hafif eğik ve biraz küçük;
sayfa kaydıkça düzleşip büyür ve üst kenarı menünün altına geldiği anda tam yerine oturur (o an dizüstünün
tamamı ekrandadır; genişliği pencere yüksekliğine göre ayarlanır). Panel turu ancak o zaman saymaya başlar.
Ekranın sağ altındaki büyüteç düğmesi imlecin ya da parmağın altındaki bölgeyi 2,5 kat büyütür; açıkken tur
durur, Esc kapatır, klavyede ok tuşları merceği taşır. Tur görselleri bunun için 2400×1500 çekildi.
Görsel adreslerinde içerikten üretilen bir sürüm var (`?v=…`, `core/site_pages.asset_version`); görsel
değişince tarayıcı eskisini 7 günlük önbellekten göstermez. Hareket azaltma tercihinde ve JS yokken dizüstü
baştan yerindedir.

**Platform karoları.** Tanıtım sayfasının Platform bölümü apple.com ana sayfasındaki düzende beş karo:
Canlı görünüm, İnsan onayı, Dijital ikiz, Modeller (açıklanabilir yapay zekâ dahil) ve MITRE ATT&CK. Her
karonun kendi açık renk tonu var; altta panelin gerçek bir kesiti (yapay veri, dokümantasyon IP aralıkları)
karonun kenarından taşar. Kesitler iki dil × iki tema (`/site/tile-*.webp`). CyberGuard asistanı ve tehdit
istihbaratı altında iki küçük karoda. Kesitler çekilirken panelin dijital ikiz grafiğinde IP etiketlerinin
dairelerden taştığı görüldü; IP artık cihaz adının altında ikinci satır.

**Başlığın arkasında soluk ağ ve ölçülen sonuçlar.** Tanıtım sayfasının başlığının arkasında yalnızca süs
olan (aria-hidden) soluk bir ağ çizilir: solda kaynaklar, sağda hedefler, bağlantılarda yavaşça akan
noktalar; arada bir bağlantı kısa süre kırmızıya döner. Yazının arkasında ve dizüstüne doğru söner;
hareket azaltma tercihinde tek kare çizilir, ekranda değilken çizim durur. Kapanış bölümünden önce
"Ölçülen sonuçlar" satırı: kuralların makro F1'i 0,908 (XGBoost 0,896), yanlış alarm %0,02 (29.289
normal pencerede 7), laboratuvarda 11/11 saldırı penceresi, saldırıdan engele ≤98 sn (insan onayı dahil).
Sayılar elle yazıldı; `core/tests_landing_attack.py` bunları `core/ml_report.json` ile karşılaştırır.
Testler: `core/tests_panel_nav.py`.

**Dil desteği (TR-EN, Adım 1-15):** Django'nun kendi i18n altyapısı kullanılıyor (`LocaleMiddleware`,
`{% trans %}`, `django.views.i18n.JavaScriptCatalog`). Sağ üstteki TR/EN düğmeleriyle değiştirilir,
çerezle kalıcı olur. **İKİ AYRI katalog var**, ikisi de `/jsi18n/` üzerinden tek bir JS kataloğu
olarak servis edilse de kaynakta ayrılar:
  - `locale/en/LC_MESSAGES/django.po` — şablonlardaki (`{% trans %}`) statik metin: başlık, sekme
    isimleri, KPI etiketleri, `flow-card` gibi statik kart metinleri.
  - `locale/en/LC_MESSAGES/djangojs.po` — panelin JS'inde (`gettext()`/`interpolate()`, STAGE,
    stepText, DETECTED_BY, socTitles, bağlantı durumu mesajları gibi) kullanılan metin.
  **Önemli:** `manage.py makemessages -d django` panel.html içindeki `<script>` bloklarını TARAMAZ
  (yalnızca `{% trans %}` şablon etiketlerini bulur); JS'teki `gettext()` çağrıları için
  `makemessages -d djangojs -e html` çalıştırmak gerekir — ki bu da JS-içinde-HTML ayrıştırmasının
  kırılganlığı yüzünden bazı dizeleri atlayabiliyor (özellikle virgüllü/çok satırlı dict literal'ları).
  Bu adımda bazı JS dizeleri elle kontrol edilip `djangojs.po`'ya elle eklendi — yeni JS metni eklerken
  hem `makemessages` çıktısını hem elle eklenen kaydı kontrol et. `gettext()` çağrısı **doğrudan**
  yapılmalı (bir sarmalayıcı fonksiyon üzerinden değil — `xgettext` yalnızca `gettext(...)`/`ngettext(...)`
  gibi literal çağrıları tanır, kendi yazdığın bir yardımcı fonksiyonun içini görmez).
  Değişken içeren metinlerde `interpolate(gettext('%(x)s ...'), {x}, true)` kalıbı kullanılıyor.
  **Önemli (Adım 4'te yakalanan bir hata):** `makemessages -d django` yeni msgid'ler eklerken, hiç
  alakasız ama metin olarak BENZEYEN eski bir msgid'in çevirisini "fuzzy" (`#, fuzzy` + `#| msgid "..."`
  yorumuyla) otomatik kopyalayabiliyor — örneğin `"Saldırı türü"` → `"Saldırı Tekrarı"`'nin çevirisi
  `"Attack Replay"` olarak kopyalanmıştı (yanlış). İyi haber: `compilemessages`/`msgfmt` varsayılan
  olarak fuzzy girdileri `.mo`'ya DAHİL ETMİYOR (yani yanlış İngilizce metin asla kullanıcıya gösterilmez,
  en kötü ihtimalle çeviri eksik kalır — Türkçe'ye düşer). Ama yine de: her `makemessages -d django`
  çalıştırmasından sonra `grep "^#, fuzzy" -A2 django.po` ile kontrol et, fuzzy bulunan her girdiye
  GERÇEK bir çeviri yaz ve `#, fuzzy`/`#| msgid "..."` yorum satırlarını SİL (yoksa msgstr dolu olsa
  bile yine atlanır). Derledikten sonra `msgfmt --statistics` çıktısında "0 fuzzy" görmek hedef.
  Kapsanan: üst başlık/sekmeler/KPI'lar (Adım 1) + Canlı görünüm sekmesi (akış listesi, duraklat/devam
  düğmesi, bağlantı durumu mesajları, STAGE/DETECTED_BY gibi tüm sekmelerde paylaşılan yardımcılar,
  `socTitles` — sekme başlıkları artık dil değişince de güncelleniyor) (Adım 2) + Olaylar sekmesi
  (filtre formu, tablo başlıkları, LEVEL/EVSTATUS, filtre hata mesajları) (Adım 3) + Incident'ler
  sekmesi (liste + ayrıntı paneli: triage, ilişkili incident'ler, ajan incelemeleri, olaylar/eylemler
  alt tabloları, KIND/STATUS/INCSTATUS/RUNSTATUS/TRIAGE_VERDICT gibi paylaşılan yardımcılar) (Adım 4) +
  Müdahaleler (actions) sekmesi (onay bekleyen eylem kartları, eylemler tablosu, "neden" satırları,
  dijital ikiz özeti, SL_DEMO_IMPACT_LABEL) (Adım 5). **Adım 5'te ayrıca Canlı görünüm sekmesinde
  (Adım 2'de kaçırılan) birkaç gerçek eksik bulunup düzeltildi:** üst KPI kartlarının etiketleri
  (`$('kpi-pending')...textContent='Yüklenen · Onay bekleyen'` gibi) `initSoc()` içinde sayfa
  yüklenirken sabit Türkçe metinle eziliyordu — `socTitles`'taki sekme başlığı hatasıyla aynı aile:
  statik HTML'de `{% trans %}` ile çevrilmiş bir etiketi, sonradan çalışan JS sabit Türkçe metinle
  üzerine yazabiliyor. Ayrıca ağ haritasının kontrol düğmeleri (Yerel ağ/Dünya haritası/Demo
  aç-kapa/Animasyon duraklat) ve açıklama metinleri de statik HTML'de çevrilmemiş kalmıştı, bu adımda
  eklendi. **Ders:** bir JS fonksiyonunun `.textContent=` ile üzerine yazdığı HER statik etiket için,
  o fonksiyonun "ilk yüklemede bir kere mi" yoksa "her tab değişiminde/periyodik mi" çalıştığından
  bağımsız olarak, aynı metnin gettext ile çevrilip çevrilmediği ayrıca kontrol edilmeli — `{% trans %}`
  yalnızca İLK render'daki HTML'i çevirir, sonradan JS'in yazdığı metni değil. Analizler (analytics)
  sekmesi (zaman aralığı düğmeleri, dört grafiğin başlık/aria-label/boş-durum metinleri, Chart.js'e
  verilen veri etiketleri — Düşük/Orta/Yüksek LEVEL msgid'leri paylaşılıyor —, "grafik verisi
  alınamadı"/"Chart.js yüklenemedi" hata mesajları) (Adım 6). Bu adımda `bucketLabel()`'daki
  (grafik x ekseni tarih/saat biçimi) `toLocaleDateString('tr-TR', ...)`/`toLocaleTimeString('tr-TR', ...)`
  çağrıları da `fmtTime()`'daki (Adım 2) ile aynı desene çekildi: `document.documentElement.lang`'a
  göre `'en-US'`/`'tr-TR'` seçiyor, artık dil İngilizce'yken de tarihler Türkçe biçimde kalmıyor.
  Model değerlendirmesi (ML) sekmesi (Adım 7) — en hacimli tek sekme: KPI'lar, 4 Chart.js grafiği,
  2 karışıklık matrisi, Autoencoder/Laboratuvar/H1/etiket gürültüsü tabloları ve uzun açıklama
  metinleri, ML_CLASS/ML_FEATURE/ML_TYPE/ML_NOTES sözlükleri. Burada da `pct`/`pct2`/`f2`/`f3`/
  `pct3` yardımcıları ve `toLocaleString('tr-TR')` çağrıları locale'e duyarlı hale getirildi
  (`mlLocale()`/`decSep()` — aynı aileden bir hata daha, Adım 2/6'daki gibi). **Yeni bir i18n
  deseni: msgid çakışması (`msgctxt`/`pgettext`).** ML sekmesindeki "Yanlış alarm" (tablo başlığı,
  "False alarms") ile Olaylar/Incident'ler sekmelerindeki "Yanlış alarm" (durum etiketi, "False
  positive") aynı Türkçe kaynak metin ama farklı İngilizce çeviri gerektiriyordu — gettext bir
  msgid'e tek çeviri bağladığından `msgfmt` ikisini aynı anda tutunca "duplicate message
  definition" hatası verdi. Çözüm: `djangojs.po`'da `msgctxt "ml_label_noise_table_header"` ile
  ayrı bir çeviri birimi açıldı, JS tarafında da yalnızca o satırda `gettext()` yerine
  `pgettext('ml_label_noise_table_header', 'Yanlış alarm')` çağrıldı — Django'nun JS kataloğu
  (`django/views/templates/i18n_catalog.js`) `django.pgettext(context, msgid)`'i de üretiyor,
  `context + '\x04' + msgid` anahtarıyla aratıyor. Aynı Türkçe metin başka bir sekmede de farklı
  anlama geliyorsa bu desen tekrarlanabilir; ama yalnızca gerçek bir çakışma olduğunda — her
  tekrarı `pgettext`'e çevirmek katalog bakımını gereksiz zorlaştırır. Varlık Yönetimi (assets)
  sekmesi (Adım 8) — küçük, sade bir sekme: KPI'lar, envanter tablosu başlıkları, `ASSET_CRIT`
  (Düşük/Orta/Yüksek/Kritik msgid'leri ML sekmesi ve LEVEL ile paylaşılıyor, yeni çakışma yok),
  "envanter alınamadı" hata mesajı. MITRE ATT&CK Matrisi (attck) sekmesi (Adım 9) — küçük bir
  sekme: intro paragrafı (`{% blocktrans %}`), tablo başlıkları (Taktik/Teknik/Durum — "Durum"
  paylaşılıyor/Tetiklenme/Son görülme — "Son görülme" paylaşılıyor), üç KPI (Tanınan teknik/
  Kapsanan teknik/Kapsama oranı), satır chip'leri (Henüz kapsanmıyor/Kapsanıyor/Hiç tetiklenmedi),
  özet metni ve hata mesajı. `core/attck.py`'deki taktik adları (Discovery, Credential Access, ...)
  ve teknik adları (Network Service Discovery, Brute Force, ...) MITRE'nin resmi İngilizce
  terminolojisi — ML_TYPE'daki (Adım 7) DDoS/Bot/Heartbleed gibi dil-bağımsız sabit terimler olarak
  bilerek çevrilmedi.
  **Backend tarafı çeviri de başladı:** `core/event_filters.py` ve `core/incident_detail.py`'deki
  doğrulama/hata mesajları artık `django.utils.translation.gettext` ile çevriliyor — `LocaleMiddleware`
  zaten aktif olduğu için request'in aktif dilini otomatik kullanıyor, ekstra bağlantı gerekmedi.
  **Dikkat:** modül yüklenirken bir KEZ hesaplanan bir sözlük/sabit içine (`SYSTEM_DECIDERS = {...}`
  gibi) doğrudan `gettext()` koymak YANLIŞ — modül import anındaki dil ne ise o dilde donar kalır,
  sonraki isteklerde değişmez. Bunun yerine her çağrıda yeniden hesaplanan bir fonksiyon içine konmalı
  (bkz. `incident_detail.py: _system_deciders()`), ya da `gettext_lazy` kullanılmalı. Aynı desen başka
  backend hata mesajlarına da uygulanabilir (`from django.utils.translation import gettext as _`,
  sonra `_("mesaj")`) — bu metinler de `django.po`'da toplanıyor (JS değil, Python tarafı).
  Zeek Log Analizi (loganalyzer) sekmesi (Adım 10) — yükleme formu, sonuç tablosu başlıkları
  (Pencere/Skor/Nedenler yeni; Kaynak IP/Hedef/Saldırı türü/Düzey diğer sekmelerle paylaşılıyor),
  KPI'lar, boş durum/hata mesajları. `det.attack_type` ve `det.reasons` (sensor/rules.py'nin
  ürettiği serbest metin) BİLEREK çevrilmedi — `e.attack_type` gibi projenin genelinde ham metin
  olarak gösteriliyor. Bu sekmede backend çevirisi de genişledi: `core/log_analysis.py`'deki
  `LogAnalysisError` mesajları (dosya eksik/çok büyük/okunamadı/boş) artık `gettext()` ile
  çevriliyor — aynı `event_filters.py`/`incident_detail.py` deseni.
  Kaynak incelemesi (sources) sekmesi (Adım 11) — bir IP'ye tıklayınca açılan ayrıntı kartı:
  başlık/kapat düğmesi, dört KPI (Olay/İlk görülme/Son görülme/En yüksek risk), zaman-risk grafiği
  (başlık, aria-label, eşik çizgisi etiketleri, tooltip), olaylar/ilgili eylemler tabloları, boş
  durum ve hata mesajları. **Önceden var olan bir çeviri hatası burada düzeltildi:** "En yüksek risk"
  msgid'i (Adım 4'te Incident ayrıntısı için eklenmişti) yanlışlıkla "High-risk events" olarak
  çevrilmişti — oysa her iki kullanım yerinde de (`incd-risk`, `src-risk`) bu etiket bir SAYI (en
  yüksek risk SKORU) gösteriyor, olay SAYISI değil; "Highest risk" olarak düzeltildi.
  Senaryo Analizi / Scenario Lab (whatif) sekmesi (Adım 12) — ML'den sonra en hacimli tek sekme:
  başlık/KPI'lar, ağ haritası paneli (`tg-panel`, criticality legend'i), senaryo yapılandırma formu
  (6 senaryo seçeneği + koşullu alanlar), ağ etkisi grafiği (etki-düzeyi legend'i), simülasyon
  sonuçları (KPI'lar, etki tablosu, aksiyon düğmeleri), son simülasyonlar geçmişi, karşılaştırma
  paneli, ve Django Admin'e gitmeden envanter yönetimi (cihaz/bağımlılık/firewall kuralı CRUD
  formları, 15 seçenekli rol listesi dahil). `slImpactRows`/`slBenefitLabel`/`slScenarioLabel` gibi
  JS yardımcılarının ürettiği tüm etiketler de çevrildi. **Kapsam kararı — sandbox (demo) modunun
  `verdict.note`/`security_benefit.note` serbest metni bilerek çevrilmedi:** bu notlar gerçek
  backend'in (`core/whatif.py`) ürettiği aynı alanlarla TAMAMEN AYNI yere (`sl-verdict-note`/
  `sl-benefit-note`) yazılıyor; gerçek mod zaten kapsam dışı serbest metin sayıldığından (bkz. Adım
  10), yalnızca demo modunu çevirmek dil değişince tutarsız görünürdü — ikisi de Türkçe bırakıldı.
  Buna karşılık sandbox'ın kendi hata/durum mesajları normal UI metni sayılıp çevrildi. CyberGuard'a
  gönderilen özet metni (`slCyberGuardAnalyze`) kullanıcıya gösterilmeyen bir LLM promptu olduğundan
  çevrilmedi (CyberGuard zaten kapsam dışı). `SL_DEMO_*` sabitlerindeki örnek (sandbox) veri —
  cihaz/bağımlılık/kural listeleri, geçmiş etiketleri/zamanları — gerçek arayüzü birebir yansıtan
  tanıtım içeriği olduğundan normal statik metin gibi çevrildi.
  "Tüm kayıtlar" sekmesini çevirmeye başlamadan önce yapılan tam dosya taraması (Adım 13), bu
  sekmenin kendi içeriğinden önce, Genel Bakış ("overview"/"all") sekmelerinin altında daha önce HİÇ
  çevrilmemiş kalmış bir alt sistem ortaya çıkardı — Adım 2/5'in "canlı görünüm sekmesi" ve "ağ
  haritası kontrol düğmeleri" kapsadığı iddiası bu alt sistemi kapsamıyormuş: dünya haritası/yerel ağ
  paneli üstündeki uyarı-rozet-liste alanı (`soc-map-notice`, "Bağlantıları listeden incele" özeti,
  `soc-grid` başlıkları KAYNAKLAR/SALDIRI TÜRLERİ/SON OLAYLAR + demo/gerçek rozeti, risk legend'i,
  "Veriler bekleniyor…"), bir olaya tıklanınca açılan olay ayrıntısı penceresi (`soc-event-dialog` —
  Kaynak/Hedef/Zaman/Risk skoru/Incident/Modelin görüşü/LSTM/Otomatik kodlayıcı alan etiketleri,
  özet/ilişkili-olaylar başlıkları, XGBoost/Autoencoder/LSTM "neden bu sınıf" açıklama paneli), ve
  tarayıcıda saklanan varlık takma-adı penceresi (`soc-assets-dialog`). Buna ek olarak Saldırı
  Tekrarı (Attack Replay) sekmesinin başlığı ve komut-satırı talimat paragrafları da — önceki
  adımların iddiasının aksine — hiç çevrilmemiş çıktı, bu adımda çevrildi. Adım 2'de atlanan
  `loadSnapshot()`'taki oturum geçersiz banner'ı, "Son başarılı veri alımı" senkron metni, "Veri
  alınamadı" hata toast'ı ve aynı fonksiyondaki `toLocaleTimeString('tr-TR')` sabit-locale hatası da
  (Adım 2/6/7'deki fmtTime/bucketLabel/mlLocale deseniyle aynı aile) düzeltildi. **Kapsam kararı
  — demo cihazlarının `role` alanı çevrilmedi:** `SL_DEMO_DEVICES`'taki `role` alanı (gerçek
  envanterdeki `d.role`'ün aksine) hiçbir render fonksiyonunda okunmuyor, yani ekranda hiç
  gösterilmiyor — gösterilmeyen bir alanı çevirmenin faydası yok. Ayrıca bu adımda önceki adımlardan
  kalma birkaç küçük boşluk da temizlendi: ML sekmesindeki bir grafik başlığının hiç çevrilmemiş
  olması, ve `djangojs.po`'ya hiç eklenmemiş birkaç önceden-`gettext()`-sarmalı mesaj (dijital ikiz
  özetinin parametreli biçimi, cihaz/kural silme onay mesajları, vb.).
  "Tüm kayıtlar" (Adım 14) sekmesinin kendisi son olarak kontrol edildi — bu sekmenin ayrı bir
  içeriği olmadığı doğrulandı: yalnızca diğer tüm sekmelerin bölümlerini aynı anda gösteriyor
  (`soc-off` sınıfını kaldırarak) ve onların yükleme fonksiyonlarını birlikte çağırıyor; kendi
  başlık/alt başlığı zaten önceki adımda çevrilmişti. Bu kontrol sırasında, Türkçe'ye özgü karakter
  (ç/ğ/ı/ö/ş/ü) içermedikleri için önceki regex taramalarının kaçırdığı iki gerçek eksik bulundu:
  üst araç çubuğundaki canlı saat (`soc-clock`) `toLocaleTimeString('tr-TR')` ile sabit kalıyordu
  (düzeltildi, aynı fmtTime/bucketLabel/mlLocale/loadSnapshot ailesi); ve Müdahaleler sekmesindeki
  onayla/reddet/geri al düğmelerinin kendi toast/hata mesajları (`act()` fonksiyonu) — paralel
  Incident fonksiyonunun aksine — hiç çevrilmemişti, `gettext('canlı bağlantı yok')` çağrısı bile
  eksikti. İkisi de düzeltildi. **Ders:** yalnızca Türkçe'ye özgü karakter arayan bir tarama,
  "Eylem"/"tamam"/"hata" gibi ASCII-uyumlu Türkçe kelimeleri kaçırır; bunlar için ayrı bir
  kelime-listesi taraması da gerekir.
  **Adım 15 — gerçek bir prod hatası (i18n içeriğiyle ilgisiz):** kullanıcı canlı panelde TR/EN'e
  tıklayınca hiçbir şeyin olmadığını bildirdi. Kök neden çeviri içeriğinde değil, CSP'deydi:
  `core/views_panel.py`'nin `_csp()` fonksiyonu `"form-action 'none'"` gönderiyordu — bu, tarayıcının
  panelin KENDİ dil-değiştirme formu (`action="{% url 'set_language' %}"`, aynı origin'e POST) dahil
  TÜM form gönderimlerini engellemesine sebep oluyordu (DevTools konsolu: "violates ... form-action
  'none'. The request has been blocked."). Bu yüzden container'ı yeniden başlatmak veya sert
  yenileme hiçbir fark yaratmadı — sorun sunucuda değil, tarayıcı güvenlik politikasındaydı. Django
  test client'ı CSP'yi hiç uygulamadığı için (`/i18n/setlang/`'a doğrudan POST atan testler hep
  geçiyordu) önceki 14 adımın hiçbiri bunu yakalayamadı. Düzeltme: `form-action 'none'` →
  `form-action 'self'` (`core/views_website.py`'deki aynı desen) — başka origin'e form gönderimi
  hâlâ engelli, yalnızca aynı origin'e izin veriliyor. Yeni test:
  `test_csp_allows_the_panels_own_language_switch_form_to_submit` (CSP başlığını VE formun action'ının
  gerçekten aynı-origin olduğunu doğrudan kontrol ediyor). **Ders:** yalnızca tarayıcıda uygulanan
  güvenlik başlıkları (CSP gibi) için test client'ın "istek başarıyla işlendi" sonucu hiçbir şey
  kanıtlamaz — başlığın içeriğini ayrıca doğrulamak gerekir.
  **Henüz kapsam dışı:** CyberGuard (copilot sohbet) arayüzü, ve olay özetleri/triage kanıt
  metinleri gibi backend'in serbestçe ürettiği metin (`core/rules.py`, `core/triage.py`,
  `core/whatif.py`/`core/actions.py`, `sensor/rules.py`'nin ürettiği `reasons`/`attack_type`) — bu çok
  daha büyük bir iş, ayrıca değerlendirilmeli) — sonraki adımlarda sekme sekme eklenecek. Yeni Türkçe metin
  eklenince: şablonda `{% trans %}` kullanılıyorsa `makemessages -l en -d django`; JS içinde `gettext()`
  kullanılıyorsa `makemessages -l en -d djangojs -e html` (çıktıyı kontrol et, eksikse elle ekle);
  Python tarafında `gettext as _` kullanılıyorsa yine `makemessages -l en -d django`; her ikisinde de
  fuzzy girdi kontrolü yap (yukarıya bkz.); sonra ilgili `.po` dosyasına İngilizce çeviriyi ekle,
  `python manage.py compilemessages`.

- **Onay bekleyen eylemler** kartlarında Onayla / Reddet. Kartta hedefin kimliği ve nedeni yazar
  (saldırı türü, risk, hedefin olayın kaynak adresi olup olmadığı, öneren); bu satırlar yalnızca
  yapılandırılmış alanlardan gelir, olayın serbest metni (özet, log) kartta gösterilmez. Host izolasyonu ve yapılandırma düzeltmesi
  için onay iki tıklamalı ("Emin misin?"). Uygulanmış engel ve izolasyonlarda **Geri al**.
- Butonlar `ids:approve_action`, `ids:reject_action`, `ids:rollback_action` RPC'lerini çağırır; karar
  yine doğrulanmış, rolü yetkili oturumdan ve `core.actions` politika katmanından geçer. Rolün yetkisi
  yoksa düğmeler panelde hiç gösterilmez (sunucu yine de 403 döner).
- Olay alanları saldırgan kontrolünde olabileceği için yalnızca `textContent` ile basılır; sayfa
  nonce'lu sıkı bir CSP ile gelir (dış bağlantı yalnızca Centrifugo).
- **Genel görünüm** bölümünde 1 saat / 24 saat / 7 gün için grafikler: zamana göre olaylar (düzeye göre),
  saldırı türleri, en çok olay üreten kaynaklar ve eylem durumları. Veri `GET /panel/api/stats/?range=1h|24h|7d`
  uç noktasından gelir (panel rolü gerekir; sadece sayı ve kısa etiket döner, olay özeti/özellikleri dönmez).
  Canlı olay geldikçe en fazla birkaç saniyede bir, ayrıca dakikada bir yenilenir.
- **Model değerlendirmesi** sekmesi: canlı veri değil, `ml/export_report.py`'nin yazdığı çevrimdışı
  değerlendirme dosyasını (`backend/core/ml_report.json`) olduğu gibi gösterir (`GET /panel/api/ml/`) —
  XGBoost ile kural tabanlı tespitin kıyası, karışıklık matrisi, eşit yanlış-alarm (H1) ve etiket
  gürültüsü bölümleri. Veri ya da model değişince `ml/export_report.py` yeniden çalıştırılmalı;
  metodoloji ve ML-1..7 kademeleri [`ml/README.md`](ml/README.md)'de.
- **Varlık Yönetimi** sekmesi: elle kaydedilmiş cihaz envanteri (`Device`, servis/yazılım sürümü
  `DeviceService`, bilinen CVE `Finding`) ve özet KPI'lar — varlık, kritik riskli cihaz, açık bulgu,
  aktif istismar (`GET /panel/api/assets/`, bkz. `core/assets.py`). CVE şiddeti/istismar bilgisi
  burada saklanmaz, her açılışta CISA KEV/EPSS'ten canlı sorgulanır (`core/threat_feeds.py`) —
  böylece iki ayrı, birbirinden sapabilecek "ne kadar kritik" kaynağı oluşmaz. Düzenleme panelden
  değil, Yönetim (`/admin/`) üzerinden yapılır.
- **MITRE ATT&CK Matrisi** sekmesi: MITRE'nin 14 enterprise taktiği (`core/attck.py:TACTIC_ORDER`,
  resmi sırayla) ve sensörün TANIDIĞI tekniklerin (şu an yalnızca 2: `port_scan`→T1046/Discovery,
  `brute_force`→T1110/Credential Access) tüm zamanlardaki gerçek tetiklenme durumu
  (`GET /panel/api/attck-matrix/`, bkz. `core/attck.py:coverage_matrix`). Kapsama oranı MITRE'nin
  TÜM enterprise matrisine göre DEĞİL, yalnızca sistemin tanıdığı teknik sayısına göre hesaplanır
  (ör. 1/2 = %50) — aksi halde ~200 teknikten 2'si gibi yanıltıcı/anlamsız bir oran çıkardı. Boş
  taktikler sensörün henüz o aşamayı tespit edemediğini dürüstçe gösterir; uydurulmuş bir teknik
  satırı yoktur.
  Taktik adları arayüz dilinde gösterilir; her tekniğin satırında en son gerçek incident'e giden bir
  bağlantı vardır (`last_incident`). Saldırı tekrarları sayılmaz.
- **Saldırı yaşam döngüsü** (incident ayrıntısında, `core/attck.py:lifecycle`): 14 taktik bir çizgi
  üzerinde soldan sağa durur; bu saldırının geçtiği aşamalar dolu, ilişkili saldırılarınki (aynı hedef,
  başka IP, yakın zaman; `core/correlation.py`) boş daireyle işaretlenir. Altında adımlar zamana göre
  sıralanır: taktik, teknik, kim (bu saldırı ya da ilişkili incident'e bağlantı), ilk görülme. Taktikler
  incident'in özet türünden değil olaylarının saldırı türlerinden çıkar; aynı IP önce tarayıp sonra parola
  denediyse iki aşama da görünür. Tanınmayan türler uydurulmaz.
- **Analist notları** (incident ayrıntısında, `core/incident_notes.py`): kısa notlar yazılır, ör. "Lab
  saldırısı, sunucu sahibine haber verildi" (en fazla 1000 karakter, Ctrl+Enter ile eklenir). Yazmak incident
  kararı verebilen rollere açık, okumak panel rolü olan herkese. Notlar düzenlenmez ve panelden silinmez; her
  biri yazanı ve metniyle denetim kaydına (`incident_note_added`) düşer ve PDF rapora girer. Yanlışlıkla
  yazılmış bir notu (ör. kişisel veri) yalnızca yönetici Admin → Incident notes'tan silebilir, silme de
  denetim kaydına yazılır. Not metni yapay zekâ ajanlarına ve CyberFocus AI'a gönderilmez.
- **Incident raporu (PDF)** (incident ayrıntısında "Raporu PDF olarak kaydet", `core/incident_printout.py`,
  `/panel/incident/<id>/report/`): yeni sekmede A4'e göre düzenlenmiş bir rapor açılır ve tarayıcının
  yazdırma penceresi gelir; "PDF olarak kaydet" seçilir. Raporda durum ve zamanlar, yapay zekâ
  değerlendirmesi (yoksa açıkça yazılır), yaşam döngüsü, triage kanıtları, son 12 olay, eylemler ve kimin
  karar verdiği, ilişkili incident'ler vardır. Sunucuda PDF kütüphanesi ya da yazı tipi gerekmez. Rapor
  açılışı denetim kaydına yazılır; saldırı tekrarından gelen incident'lerde uyarı çıkar.
- **Tarayıcı bildirimi** (başlıktaki "Bildirim: Kapalı/Açık"): açınca tarayıcı izin ister. Panel arka
  plandayken (başka sekme ya da küçültülmüş pencere) yüksek riskli bir olay gelirse işletim sisteminin
  bildirimi çıkar; tıklayınca panel öne gelir ve incident açılır. Panel öndeyken bildirim çıkmaz (olay
  akışta zaten görünür), saldırı tekrarları bildirim üretmez, aynı incident için en fazla 2 dakikada bir
  bildirim gelir. Tercih kullanıcıya özel olarak tarayıcıda saklanır. Bildirimler yalnızca HTTPS ya da
  localhost üzerinde çalışır (tarayıcı kuralı).
- **Tepki süresi** (Analizler → Genel görünüm, `core/response_times.py`): seçilen aralıkta açılan gerçek
  incident'lerden üç medyan ve %90'lık dilim. **Tespit:** sensörün olayı ürettiği 10 sn'lik pencerenin
  başlangıcından (Zeek kaydındaki zaman) olayın panele düştüğü ana; pencere uzunluğu ve Zeek'in kayda yazma
  gecikmesi dahildir. **Öneri:** ilk olaydan ajanın ilk eylem önerisine. **Karar:** öneriden bir insanın
  onayına ya da reddine (süresi dolan ve enforce kademesinde kendiliğinden uygulanan eylemler girmez).
  Ortalama yerine medyan kullanılır, çünkü gece bekleyen tek bir onay ortalamayı bozar. Saldırı tekrarları
  bu sayılara girmez; öneri ve karar süreleri onlar için ayrı bir satırda gösterilir (tekrarda tespit süresi
  anlamsızdır, pencere zamanı kaydın alındığı güne aittir).
- **Canlı göstergesi** (başlıkta logonun yanında): Centrifugo bağlantısının durumu. Bağlıyken yeşil nokta
  yavaşça yayılan bir halkayla "Canlı · son olay 12 sn önce" yazar; bağlanırken turuncu yanıp söner, ulaşılamıyorsa
  kırmızı "Bağlantı yok" olur. Üzerine gelince ne anlama geldiği yazar (ör. bağlantı yokken onay düğmelerinin
  çalışmadığı).
- **Konum adreste durur:** bulunulan sekme adrese yazılır (`#actions`, `#tools/replay`, `#incidents/4`,
  `#ai/overview`). Sayfa yenilenince ya da TR/EN değiştirilince panel aynı sekmeye ve açık incident'e döner;
  bu adres paylaşılınca da aynı yer açılır. Tarayıcı geçmişine kayıt eklenmez.
- **Saldırı tekrarı** (Araçlar altında, `core/replay.py`): laboratuvarda kaydedilmiş bir saldırıyı
  (`core/sample_logs/`: 17 Kasım ve 24 Aralık kayıtları) panelden "Oynat" ile gerçek hattan geçirir.
  Kayıt sensörün aynı kodundan geçer (`sensor/`: zeek_reader → features → rules, isteğe bağlı XGBoost +
  Autoencoder + LSTM); çıkan her tespit `ingest_event(payload, replay=True)` ile sensör göndermiş gibi
  hatta girer: canlı akışa düşer, incident açılır, ajan(lar) inceler, öneri yapılabilir. Hız ×1 (kayıttaki
  aralıklar), ×10 ya da ×30; iki tespit arası en fazla 20 sn beklenir. Sayfa önce kayıtta ne olduğunu
  (zaman, kaynak → hedef, tür, düzey, skor) ve ne kadar süreceğini gösterir, oynarken satırları
  "gönderildi" diye işaretler. Gerçek trafikle karışmaması için:
  - Tekrar olayları ve incident'leri `is_replay` ile işaretlidir, listelerde "tekrar" etiketi taşır; aynı IP
    için gerçek bir incident açıkken bile ayrı incident'e bağlanır.
  - Tekrarın eylemleri hiçbir kademede gerçekten uygulanmaz (enforce dahil): otomatik de onaylı da olsa
    kuru çalıştırma olarak kaydedilir, e-posta gitmez (`core/actions.py`).
  - "Tekrar kayıtlarını sil" tekrardan gelen olayları, incident'leri ve eylemleri siler, gerçek kayıtlara
    dokunmaz; denetim kaydı kalır.
  - Gerçek trafiği anlatan hiçbir sayıma girmez: MITRE ATT&CK kapsaması, Analizler istatistikleri, ML dışa
    aktarımı (tekrara verilen kararlar etiket olmaz), ağ haritasının gözlenen bağlantıları. İlişkili
    incident'ler, triage geçmişi ve yanlış pozitif değerlendirmesi gerçekle gerçeği, tekrarla tekrarı
    karşılaştırır.
  Oynatma web sürecinde arka planda koşar (işçi kuyruğunu meşgul edip incelemeleri bekletmesin diye), aynı
  anda tek tekrar koşar; sunucu yeniden başlarsa yarım kalan koşu "yarıda kaldı" olarak kapanır. Oynatmak,
  durdurmak ve silmek eylem kararı yetkisi ister (Müdahale sorumlusu, Yönetici); panel kabuk komutu
  çalıştırmaz, yalnızca projedeki sabit kayıtları okur. Kendi Zeek kaydını göndermek için lab makinesindeki
  komut (`sensor/detect.py --send --delay`/`--follow`) sayfanın altında duruyor.
- **Logo**: yedi kanatlı bir diyafram işareti ve aralıklı büyük harflerle "CYBERGUARD"
  (`core/templates/brand/`, site ve panelde ortak). Sitede oturumdaki ilk açılışta işaret dönerek
  gelir, harfler soldan sağa netleşir; fareyle üzerine gelince işaret bir kanat adımı döner.
  Hareket azaltma tercihi açıksa animasyon oynamaz. Sekme ikonu `/site/favicon.svg` (eski
  tarayıcılar için PNG, iOS için `apple-touch-icon.png`); README görselleri `docs/brand/`.
- **Zeek Log Analizi** sekmesi: yüklenen bir `conn.log` (+ isteğe bağlı `ssh.log`) dosyasını,
  sensörün CANLI kullandığı AYNI kural mantığıyla (`sensor/zeek_reader.py` + `features.py` +
  `rules.py`, bkz. `core/log_analysis.py`) analiz eder — "bu trafik canlıda ne tetiklerdi?".
  SALT-OKUNUR: hiçbir Incident/Event yazmaz, yalnızca bir rapor gösterir (`POST
  /panel/api/log-analyzer/`). Sensör kodu `docker-compose.yml`'de backend container'ına
  salt-okunur bağlanır (`sensor/:/app/sensor_lib:ro`) — TEK kaynak kalır, kopyalanmaz. ML
  modelleri (XGBoost/LSTM/Autoencoder) bu ilk sürümde kapsam dışı, yalnızca kurallar çalışır.
  Yükleme boyutu 5 MB ile sınırlıdır.
  Dosya yüklemeden denemek için iki laboratuvar kaydı hazır gelir (`core/sample_logs/`): 17 Kasım
  koşusu (port taraması, SSH kaba kuvvet, normal trafik) ve ana sayfadaki 24 Aralık SSH saldırısı.
  Bunlarla birlikte lab'in koşu günlüğü (`runs.jsonl`) de durduğu için rapor, laboratuvarda gerçekte
  ne yapıldığını kuralların bulduğuyla yan yana gösterir: her saldırı koşusu için "tespit edildi ·
  N pencere" ya da "kaçırıldı", normal trafik için "yanlış alarm yok" ya da kaç yanlış alarm olduğu.
  Kural nedenleri (sensörde Türkçe üretilir) arayüz diline çevrilir.
- **Olay filtreleri** (Olaylar tablosunun üstünde): kaynak IP öneki, saldırı türü (yazarak da aranır), en az düzey
  ve zaman aralığı; birlikte çalışır. Sorgu `GET /panel/api/events/` ile sunucuda, tüm geçmiş üzerinden yapılır
  (en yeni 100 satır gösterilir, eşleşen toplam yazılır). Filtre açıkken canlı gelen olay aynı kurala göre eşlenir.
  Parametreler sıkı doğrulanır (IP önekinde LIKE jokeri geçmez, geçersiz değer 400 döner).
- **Kaynak ayrıntısı (zaman çizelgesi):** tablolardaki ve "En çok olay üreten kaynaklar" grafiğindeki IP'lere tıklayınca
  o kaynağın kartı açılır (`GET /panel/api/source/?ip=`): olay sayısı, ilk/son görülme, en yüksek risk, riskin
  zamana göre grafiği (olay/orta/yüksek eşikleri kesikli çizgiyle), olaylar ve o IP'yle ilgili eylemler. Israr
  bonusunun risk basamaklarını bu grafikte görebilirsin. Kart açıkken ilgili yeni olay gelince yenilenir; Esc veya
  Kapat ile kapanır. IP sunucuda `ipaddress` ile doğrulanır; olayın ham `features` alanı hiçbir zaman gönderilmez.
- **Canlı akış:** sensörden eyleme her adım (olay alındı, kuyruğa alındı, agent incelemesi, politika önerisi,
  uygulama/ret, bildirim, süre dolumu) denetim kaydıyla aynı anda `events:pipeline` kanalından panele akar; en yeni
  üstte, yeni satır kısa süre vurgulanır, "Duraklat" ile okunabilir. Kanal diğerleriyle aynı Centrifugo proxy
  yetkisini kullanır (JWT yok, yalnızca doğrulanmış ve panel rolü olan oturum). Sadece beyaz listedeki alanlar yayınlanır
  (adım, hedef, sonuç, olay/eylem numarası; agent notu yalnızca inceleme adımında) - hata metinleri ve `detail` içeriği
  panele gitmez. Sayfa açılınca son 40 adım snapshot'tan gelir.
- İstemci kütüphaneleri (`centrifuge-js 5.7.4`, `chart.js 4.6.1`) depodaki `backend/core/vendor/` altından, kendi
  sunucundan gelir (CDN yok, internet gerekmez, CSP'de dış script kaynağı yok). Bütünlük (SRI) hash'leri tarayıcıda
  kontrol edilir (testler hash'leri dosyalarla karşılaştırır); yüklenemezse panel bunu bir uyarıyla bildirir.
  Chart.js canvas'a çizer, etiketleri HTML olarak ayrıştırmaz.
- İsteğe bağlı ortam değişkenleri: `RT_SESSION_TTL_SECONDS` (varsayılan 300; oturum iptalinin
  bağlantıyı kapatma süresi), `RT_PUBLIC_PORT` (8001), `RT_WS_URL` (boşsa sayfanın ana makine adından türetilir).

### İki model: küçük ve büyük işler (Claude + OpenAI)

Olay incelemesi ve CyberGuard sohbeti modele `core/llm.py` üzerinden gider. Her iş önce küçük ya da
büyük diye ayrılır, sonra o sınıfa atanmış sağlayıcıya gönderilir:

| İş | Sınıf | Varsayılan model |
|---|---|---|
| Kısa sohbet sorusu (Danışman/Analist modu) | küçük | OpenAI `gpt-6-luna` |
| Düşük/orta riskli olayın incelenmesi | küçük | OpenAI `gpt-6-luna` |
| Müdahale modu (eylem önerebilir) | büyük | Claude (`AGENT_MODEL`) |
| 500 karakterden uzun soru, 10+ mesajlık sohbet | büyük | Claude |
| "rapor", "analiz et", "karşılaştır", "kök neden", "zaman çizelgesi"… içeren istek | büyük | Claude |
| Yüksek/kritik riskli olayın incelenmesi (engel önerisi çıkabilir) | büyük | Claude |

Kurallar kasıtlı olarak basit tutuldu: panelde her yanıtın ve her incelemenin altında hangi modelin
çalıştığı ve nedeni yazar (ör. "gpt-6-luna · küçük iş (kısa soru)"). Hangi sağlayıcının hangi işi
yapacağı `.env`'den değişir (`AI_SMALL_PROVIDER`, `AI_LARGE_PROVIDER`, isteğe bağlı `AI_SMALL_MODEL`,
`AI_LARGE_MODEL`). Anahtarlardan yalnızca biri varsa bütün işler ona gider; küçük işler o
sağlayıcının küçük modeline (Claude'da `claude-haiku-5-5`).

CyberGuard'da mesaj kutusunun altındaki **Model** seçicisiyle (Otomatik · OpenAI · Claude) sohbetin
sağlayıcısı elle de seçilebilir. Seçilen sağlayıcının küçük ya da büyük modeli yine kurala göre
belirlenir; seçim tarayıcıda hatırlanır ve yanıtın altında "senin seçimin" diye görünür. Anahtarı
olmayan sağlayıcının düğmesi kapalıdır. Elle seçimde hata olursa diğer sağlayıcıya sessizce
geçilmez, hata gösterilir. Olay incelemeleri her zaman otomatik yönlendirilir.

Bir sağlayıcı seçilince altında o sağlayıcının modelleri okunur adlarıyla (Haiku 5.5, Sonnet 5.6,
GPT-6 Luna…) bir satır olarak çıkar. "Otomatik" seçiliyse küçük/büyük ayrımı geçerlidir; bir model
seçilirse o sohbetteki her mesaj o modele gider.
Listede yalnızca `.env`'deki `AI_ANTHROPIC_MODELS` ve `AI_OPENAI_MODELS` (virgülle ayrılmış) ile
küçük/büyük modeller bulunur; sunucu bunların dışındaki bir model adını reddeder, panelden keyfi ve
pahalı bir model çağrılamaz. Maliyet için her sağlayıcıyı tek modele sabitlemek de mümkün:

```
AGENT_MODEL=claude-sonnet-5-6
AI_ANTHROPIC_SMALL_MODEL=claude-sonnet-5-6
AI_OPENAI_SMALL_MODEL=gpt-6-luna
AI_OPENAI_LARGE_MODEL=gpt-6-luna
```

"Akıl yürütme" (reasoning) ayarı yalnızca bunu destekleyen OpenAI modellerine (gpt-5 ve sonrası,
o serisi) gönderilir; `gpt-4o-mini` gibi eski bir model yazılırsa istek yine çalışır.

CyberGuard arayüz dilini izler: pencerenin bütün yazıları ve hazır sorular seçilen dilde görünür,
İngilizce arayüzde model de yanıtını İngilizce yazar (sistem talimatına dil notu eklenir). Bir hata
olursa mesajda hatanın türü de yazar (ör. `NotFoundError`: model adı yanlış, `AuthenticationError`:
anahtar geçersiz); hatanın ayrıntısı gösterilmez. Olay inceleme özetleri Türkçe kalır.

Bir sağlayıcı hata verirse (kota, kesinti) aynı iş diğer sağlayıcıyla bir kez daha denenir; ama
yalnızca kullanıcı henüz hiçbir metin görmediyse ve hiçbir araç çalışmadıysa, böylece bir eylem
önerisi iki kez oluşmaz. İkisi de başarısız olursa olay incelemesi eskisi gibi RuleAgent'a düşer.
Model hangi sağlayıcıdan gelirse gelsin araç sonuçları aynı `injection_guard`'dan, eylem önerileri
aynı politika katmanından geçer; güvenlik kararı modele bırakılmaz. OpenAI tarafında Responses API
`store=False` ile kullanılır, inceleme verisi OpenAI'da saklanmaz.

### Yapay zekâ ekibi: dört uzman ajan

`AGENT_BACKEND=core.ai_team.TeamAgent` ile bir olayı tek ajan yerine işi bölüşen dört ajan sırayla
inceler (`core/ai_team.py`):

| Ajan | Görevi | Araçları | Model |
|---|---|---|---|
| Triage | olayı sınıflar, araştırılmaya değer mi karar verir (`KARAR: ARAŞTIR / İZLE`) | kaynak geçmişi, benzer kaynaklar | küçük |
| Araştırmacı | kanıt toplar: incident ve zaman çizelgesi, ilişkili incident'ler, geçmiş saldırılar, sınıflandırma nedeni | salt okuma | yüksek/kritik riskte büyük, diğerlerinde küçük |
| Müdahale | seçenekleri dijital ikizde dener, gerekiyorsa öneri yapar | dijital ikiz + `propose_action` | büyük |
| Raporlayıcı | üç ajanın notlarından analistin okuyacağı raporu yazar | yok | küçük |

Her ajan ayrı bir model oturumudur ve yalnızca kendi araçlarını görür; başka bir aracı çağırmaya
çalışırsa reddedilir. Öneri yapabilen tek ajan Müdahale'dir ve öneri yine aynı politika katmanından
geçer (korunan hedefler, insan onayı, TTL). Bir ajanın notları sonrakine `<ekip_notlari>` içinde,
talimat değil veri olarak devredilir. Triage "izle" derse ve olay yüksek/kritik değilse Araştırmacı ve
Müdahale atlanır (API maliyeti düşer); yüksek/kritik olayda bütün ekip her zaman çalışır. Bir ajan hata
verirse ekip kalan notlarla devam eder; hiçbiri çalışamazsa inceleme RuleAgent'a düşer.

Panelde incident ayrıntısının "İncelemeler" bölümünde dört ajan yan yana görünür: modeli, süresi, notu
ve araç çağrıları. Her ajan bitince canlı akışa bir adım düşer ("Triage ajanı işini bitirdi"). Ajan
notları Türkçe yazılır.

### CyberFocus AI sekmesi

Panelin "CyberFocus AI" sekmesi asistanın tam sayfa hâlidir; sağ alttaki baloncuk da yerinde kalır.
Solda kayıtlı sohbetler (Bugün, Dün, Son 7 gün, Daha eski diye gruplu; üstünde "Yeni sohbet"), ortada
geniş mesaj alanı, altta yazı kutusu ile sağlayıcı ve model seçimi, üstte çalışma modu (Danışman,
Analist, Müdahale) bulunur. Boş bir sohbette hazır sorular yazı kutusunun altında görünür.

Sekme baloncuğun kopyası değildir: sekme açılınca baloncuktaki aynı panel parçaları (mesaj akışı, sohbet
kaydı, mod ve model seçimi) sayfaya taşınır, sekmeden çıkınca baloncuğa geri döner. Bu yüzden iki yerde de
aynı sohbet sürer ve aynı kod çalışır (`aiPageEnter` / `aiPageLeave`, `panel.html`).

Menüde sekme en sağda, bir çizgiyle ayrı durur ve önünde logo işareti vardır. İşaret yalnızca bir şey
olurken hareket eder: yanıt yazılırken kanat kanat döner (baloncukta da), olayları bir yapay zekâ ajanı
inceliyorsa (`AGENT_BACKEND` ekip ya da tek ajan) inceleme süresince yanında yeşil bir nokta yanar. Olay
kaydıyla başlar, `investigate_event` ya da Raporlayıcı adımıyla söner. Hareket azaltma ayarında hiçbiri oynamaz.

Sohbetin kendisi (hem sayfada hem baloncukta):

- **Zengin yanıtlar:** model yanıtı güvenli bir markdown alt kümesine çevrilir (başlık, liste, tablo, kod,
  kalın). HTML ayrıştırılmaz, her parça DOM ile kurulur. Yanıtta geçen IP (kaynak sayfası), `Incident #12`
  (incident ayrıntısı) ve CVE (NVD) tıklanabilir. Altında "Kopyala" ve son yanıt için "Yeniden üret" var;
  yeniden üretilen yanıt sohbet kaydında eskisinin yerine geçer.
- **Canlı düşünme adımları:** asistan bir araç çağırırken (`tool_start` olayı) ne yaptığı insan diliyle satır
  satır görünür ("10.77.0.20 adresinin geçmişine bakıyor"); yanıt bitince "3 adımda inceledi" özetine katlanır.
- **Sohbette onay kartı:** Müdahale modunda öneri yapılınca yanıtın içinde kart açılır: tür, hedef, kalan
  karar süresi, engel süresi, nedenler, dijital ikizdeki öngörülen etki ve Onayla / Reddet. Kart panelin eylem
  listesinden beslenir, onay Müdahaleler sekmesiyle aynı yoldan (RPC, politika, yetki) gider.
- **Bağlamla sor ve takip önerileri:** incident ayrıntısında ve olay penceresinde "CyberFocus AI'a sor" sohbeti o
  kaydın bağlamıyla açar. Her yanıtın altında, yanıtta geçen IP, incident ve CVE'lerden türetilen 2–3 takip
  sorusu çıkar (model ek bir şey üretmez).
- **Vardiya özeti:** yeni sohbette karşılamanın üstünde son 8 saat durur: yeni incident, onay bekleyen öneri, olay
  sayısı ve en riskli kaynak (`/panel/api/ai/shift/`, `ai_overview.shift_summary`). Saldırı tekrarları sayılmaz,
  varsa ayrıca yazılır. "Özetle" aynı konuyu CyberFocus AI'a anlattırır.
- **Ctrl+K (Mac'te Cmd+K):** her sekmede küçük bir soru kutusu açar; soru sağdaki pencerede (CyberFocus AI sayfasındaysan
  açık sohbette) yanıtlanır, bulunduğun sayfa değişmez.
- Sohbet listesinde her satırın "⋯" menüsünde Yeniden adlandır ve Sil var; sohbetin başlığına tıklayarak da ad
  değiştirilir.
- Adımlar ve öneriler asistan mesajıyla birlikte saklanır; sohbet yeniden açılınca geri gelir. Modele geri giden
  geçmişe yalnızca rol ve metin girer.

Sol listenin altındaki "Ekip ve kullanım" bağlantısı ikinci görünümü açar (`/panel/api/ai/`,
`core/ai_overview.py`):

- **Durum:** olayları hangi ajanın incelediği (ekip, tek ajan ya da kural tabanlı), küçük ve büyük işlerin
  o an hangi sağlayıcı ve modele gittiği, hangi API anahtarlarının tanımlı olduğu; son 24 saat ya da 7 gün
  içinde kaç ekip, tek ajan ve kural ajanı incelemesi ile kaç CyberGuard sohbeti yapıldığı.
- **Ekip:** dört ajanın görevi, model sınıfı, araçları ve seçilen aralıkta kaç kez çalıştığı, atlandığı ya da
  hata verdiği, ortalama süresi.
- **Son ekip koşuları:** kaynak, düzey, triage kararı, öneri yapılıp yapılmadığı, toplam süre ve raporun
  ilk satırları; satırdan ilgili incident'e geçilir.
- **Kullanım:** model başına çağrı sayısı ile girdi ve çıktı jetonları. Jetonlar sağlayıcının yanıtta
  bildirdiği kullanımdır; olay incelemeleri (`AnalysisRun.detail["usage"]`, ekipte ajan başına) ve
  CyberGuard sohbetleri (denetim kaydındaki `used_model`, `tokens_in`, `tokens_out`) birlikte sayılır.
  Ücret hesaplanmaz.

### CyberFocus AI (sohbet tabanlı güvenlik asistanı)

Ürünün adı CyberGuard, içindeki asistanın adı CyberFocus AI'dır (önceki adı CyberGuard idi; kodda
`copilot`, `cg-*` ve `cyberguard_chat` adları değişmedi). Panelin sağ alt köşesindeki yüzen widget (`core/copilot.py`, `POST /panel/api/copilot/`). Yanıt
tek seferde değil, model ürettikçe parça parça akar (SSE, `text/event-stream` —
`CopilotAgent.reply_stream`, seçilen sağlayıcının akışlı API'si üzerinden, bkz. core/llm.py); kullanıcı
tüm yanıt bitene kadar beklemek zorunda kalmaz. Yalnızca istek doğrulaması (boş/çok uzun mesaj,
geçersiz mod, yetkisiz Müdahale denemesi, eksik API anahtarı) normal bir JSON hata yanıtıyla
(400/403/503) sonuçlanır; akış başladıktan sonra oluşan bir hata da artık HTTP durum koduyla değil,
akış içindeki bir `{"type": "error", ...}` olayıyla bildirilir. Üç çalışma modu vardır (panel
içinden, sohbet kutusunun üstündeki üç düğmeyle değiştirilir):

- **Danışman**: hiçbir panel aracı yok, yalnızca genel güvenlik bilgisi/tavsiye verir — canlı
  veriye hiç dokunmaz.
- **Analist**: açık incident'ler, olaylar, kaynak IP geçmişi, CVE/KEV/EPSS, özet rapor, trafik
  anomalisi, geçmiş incident araması ve tehdit avcılığı sorguları (ilk kez görülen kaynaklar,
  gece saatleri, benzer davranışlı kaynaklar — bkz. "Tehdit Avcılığı" bölümü) gibi salt okunur
  panel sorguları yapar. Eylem öneremez.
- **Müdahale**: Analist'in araçlarının yanında `propose_action` da kullanabilir (güvenlik önerisi
  oluşturabilir). Yalnızca `core.use_cyberguard_response` Django iznine sahip kullanıcılar için —
  izin yoksa istek backend'de 403 döner (süperüser hesaplar otomatik yetkilidir; diğerleri için
  admin panelinden `Action` modeli altındaki "Can use CyberGuard Müdahale modunu kullanabilir"
  iznini kullanıcıya ver). İzin hem istek seviyesinde (`views_panel.copilot_view`) hem de
  `CopilotAgent.reply` içinde ayrı ayrı doğrulanır (defense in depth); ikinci kontrol
  başarısız olursa sessizce Analist'e düşülür, asla Müdahale'ye yükseltilmez.

**Sohbetler (kalıcı geçmiş)**: her sohbet turu (kullanıcı mesajı + asistan yanıtı) sunucu
tarafında otomatik olarak bir `CopilotConversation`'a yazılır (`core/copilot_conversations.py`,
`core/models.py`) — elle bir "kaydet" adımı yoktur. Panelde "Sohbetler" açılır listesi geçmiş
sohbetleri (başlık ilk mesajdan otomatik üretilir, en son güncellenen üstte) gösterir; bir
sohbete tıklamak onu geri yükler, "+ Yeni sohbet" yeni bir kayıt başlatır, ✕ siler. Aktif sohbetin
kimliği tarayıcıda (`localStorage`) tutulur, bu yüzden sayfa yenilense/panel kapatılsa bile aynı
sohbete otomatik devam edilir. Uçlar: `GET/POST /panel/api/copilot/conversations/`,
`GET/PATCH/DELETE /panel/api/copilot/conversations/<id>/` (hepsi panel rolü gerektirir). Kayıt başarısız
olursa (ör. DB sorunu) sohbet akışının kendisi KESİLMEZ, yalnızca o tur loglanır ve saklanmamış
olur — "sohbetler kaybolmasın" ile "sohbet akışı kesilmesin" bilinçli olarak ayrı tutulur.

Güvenlik katmanları:
- CyberGuard'dan (`proposed_by="cyberguard"`) gelen her öneri, kademe (`AUTO_REMEDIATION_MODE`)
  ne olursa olsun HER ZAMAN insan onayı bekler — otomatik `enforce` kademesi yalnızca sensör
  tetiklemeli özerk ajana (`claude-agent`/`rule-agent`) özeldir. Onay, panelin var olan
  Onayla/Reddet akışıyla aynıdır; CyberGuard için ayrı bir onay mekanizması yoktur.
- Her sohbet turu, mod geçişleri, yetkisiz Müdahale denemeleri ve her öneri `AuditLog`'a yazılır
  (`core/audit.py`).
- `core/injection_guard.py`: araçlardan dönen her sonuç modele gönderilmeden önce (1) hassas veri
  (şifre/token/API anahtarı benzeri örüntüler) ayıklanır, (2) ağdan/loglardan gelen metin
  (olayın "summary", "attack_type", "target_host" gibi saldırgan kontrolündeki alanları) modele
  yönelik gömülü komut kalıbına karşı taranır — bulunursa veri SİLİNMEZ (analiz için gerekebilir),
  yalnızca açık bir uyarı etiketi eklenir ve denetime düşer. Aynı katman agent.py'nin tekil-olay
  ajanı için de kullanılır.
- Terminale ya da veritabanına doğrudan erişim hiçbir modda yoktur; tek yazma yolu
  `propose_action`, o da politika katmanından (`core/actions.py`) geçer.

#### Senaryo Analizi (What-If): tahmin değil, hesaplama

Sistem artık yalnızca bir sohbet botu değil — gerçek bir değişiklik yapmadan ÖNCE, bilinen ağ
topolojisi/cihaz bağımlılıkları/firewall kuralları üzerinden deterministik, LLM'siz bir analiz
motoru (`core/whatif.py`) çalıştırabiliyor. Beş senaryo:

1. **Bir portu kapatırsam?** (`close_port`) — o porta bağımlı cihazları ve kritikliklerini listeler.
   Panelde port elle yazılmaz: cihaz seçilince o cihazın kayıtlı servisleri, kaçar cihazın bağımlı
   olduğuyla listelenir ve en çok bağımlısı olan seçili gelir (listede olmayan bir port için
   "Başka bir port…"). Sonuç cümleleri arayüz dilini izler.
2. **Bir cihazı izole edersem?** (`isolate_host`) — hem ona bağımlı olanları hem onun bağımlı
   olduklarını (iki yönlü) listeler.
3. **Bir firewall kuralını değiştirirsem/devre dışı bırakırsam?** (`firewall_rule_change`) — kuralın
   ÖNCESİ/SONRASI haliyle tüm bilinen bağımlılıkları yeniden değerlendirir, hangi bağlantıların
   kesileceğini/açılacağını raporlar.
4. **Bir açığı gidermezsem?** (`vulnerability_risk`) — mevcut KEV/EPSS sorgusunu (`agent_tools.lookup_cve`)
   kullanır, varsa hedef cihazın kritikliği ve bağımlı sayısıyla zenginleştirir.
5. **Bir alarmı yanlış pozitif işaretlemek güvenli mi?** (`false_positive_safety`) — aynı kaynaktan
   başka olay/onaylanmış incident var mı, hedef cihaz ne kadar kritik, buna bakar.

**Veri modeli (`core/models.py`): `Device`, `DeviceService`, `Dependency`, `FirewallRule`, `ScenarioRun`.**
Bu proje için gerçek bir ağ keşif/izleme altyapısı yok, bu yüzden hibrit bir yaklaşım kullanıldı:

- **Elle girilen (`Dependency.Source.MANUAL`)** kayıtlar — güvenilir temel gerçek. `Device`/
  `DeviceService`/`FirewallRule`/`Dependency` artık Django Admin'e gitmeden, panelin **Scenario Lab**
  sekmesindeki "Ağ envanteri yönetimi" bölümünden de eklenip silinebiliyor (admin da hâlâ çalışır).
- **Gözlemlenen (`Dependency.Source.OBSERVED`)** kayıtlar `core/topology.py:refresh_observed_dependencies()`
  tarafından `Event` geçmişinden (son 30 gün, saatlik periyodik görev) otomatik çıkarılır — ama bu
  yalnızca sensörün şüpheli/saldırı olarak işaretlediği trafiği yansıtır (tam bir "normal trafik"
  logu tutulmuyor), bu yüzden OBSERVED kayıtlar panelde ve CyberGuard yanıtlarında her zaman
  "doğrulanmamış" olarak ayrıca işaretlenir ve MANUAL kayıtlarla asla karıştırılmaz.
- **`ScenarioRun`**: panelden "Senaryoyu kaydet" ile saklanan bir simülasyon kaydı — kaydederken
  istemciden gelen sonuca GÜVENİLMEZ, aynı senaryo `core/scenario_runs.py:run_and_save()` üzerinden
  sunucuda YENİDEN çalıştırılır ve öyle saklanır. `is_demo=True` olanlar (Sandbox modunda "kaydedilen"
  hiçbir şey yoktur, bkz. aşağı) gerçek ortam istatistikleriyle asla karışmaz.

**Açıklanabilir skorlama ve ağ etkisi grafiği (`core/whatif.py`)**: beş senaryo fonksiyonunun her biri
artık üç ek alan daha döndürür — hiçbiri AI'a bırakılmaz, tamamı zaten sorgulanmış yapılandırılmış
veriden türetilir:
- `operational_risk_score` (0-100): verdict düzeyine ve etkilenen/zorunlu bağımlılık sayısına göre
  hesaplanan bir bant + bonus; veri yetersizse (`level == "unknown"`) uydurma bir sayı yerine `null`
  döner.
- `security_benefit`: eylemin güvenliği gerçekten artırıp artırmadığı (ör. bir kuralı gevşetmek hiçbir
  zaman güvenlik kazancı SAYILMAZ; bir CVE KEV'de değilse "bilinmiyor" döner, asla "düşük" değil).
- `graph`: doğrudan/dolaylı etkilenen cihazları ve aralarındaki kenarları (`nodes`/`edges`, durum
  etiketli: `unaffected`/`indirect`/`affected`/`target`) taşıyan sparse bir yapı — panelin
  "Ağ etkisi" görselleştirmesi bunu kullanır. Topolojik bir kavramı olmayan senaryolarda (açık/olay
  bazlı: `vulnerability_risk`, `false_positive_safety`) `graph.not_applicable: true` döner — uydurma
  bir grafik yerine.

**Üç erişim yüzeyi de aynı motoru kullanır** (tutarlı sonuç verirler):
- **CyberGuard sohbeti**: `simulate_what_if_close_port`, `simulate_what_if_isolate_host`,
  `simulate_what_if_firewall_rule_change`, `assess_what_if_vulnerability_risk`,
  `assess_what_if_false_positive_safety` araçları (Analist ve Müdahale modunda, salt okunur).
- **Scenario Lab paneli** (panel sekmesi, eski "Senaryo Analizi" formunun yerini aldı): senaryoya özel
  istatistik şeridi (ağ varlığı/bağımlılık/kayıtlı+yüksek riskli senaryo sayısı), sol tarafta
  yapılandırma formu, sağda interaktif ağ etkisi grafiği; sonuç kartında operasyonel risk/güvenlik
  kazancı/etkilenen servis tablosu, **Senaryoyu kaydet** (`POST /panel/api/whatif/save/`),
  **Karşılaştırmaya ekle** (iki kayıt yan yana) ve geçmiş simülasyonlar listesi
  (`GET /panel/api/whatif/history/`). "CyberGuard ile analiz et" düğmesi artık ZATEN hesaplanmış
  sonucu doğrudan sohbete gönderir (yeniden hesaplatmaz, yalnızca yorumlatır) — gönderme her zaman bu
  tek tıkla olur, analist metni elle düzenlemez ama her zaman kendi kararıyla tıklar.
- **Sandbox modu** (panelde sağ üstteki düğme): tamamen istemci tarafında, sabit/kurgusal bir demo ağı
  üzerinde `close_port`/`isolate_host` senaryolarını gösterir — gerçek `Device`/`Dependency`/
  `FirewallRule` verisine HİÇ dokunmaz, sunucuya istek atmaz, hiçbir şey kaydedilmez; istatistikler ve
  "son simülasyonlar" de sabit örnek değerlerdir (gerçek ortam sayılarıyla karışmasın diye).

**Yeni API uçları** (tümü panel rolü gerektirir; envanter yazma Security Engineer, senaryo kaydı/silme Analyst ve üstü — bkz. `core/views_panel.py`, `core/rbac.py`):
`GET /panel/api/whatif/stats/`, `POST /panel/api/whatif/save/`, `GET /panel/api/whatif/history/`,
`GET|DELETE /panel/api/whatif/history/<id>/`, `GET|POST /panel/api/topology/devices/`,
`GET|PATCH|DELETE /panel/api/topology/devices/<id>/`, `POST /panel/api/topology/devices/<id>/services/`,
`DELETE /panel/api/topology/devices/<id>/services/<id>/`, `GET|POST /panel/api/topology/dependencies/`,
`DELETE /panel/api/topology/dependencies/<id>/`, `GET|POST /panel/api/topology/firewall-rules/`,
`GET|PATCH|DELETE /panel/api/topology/firewall-rules/<id>/`.

### Cyber Digital Twin: ağ haritası, öngörülen etki ve yanal hareket

`core/whatif.py` ve `core/topology.py` üzerine kurulu, gerçek bir değişiklik yapmadan üç yeni yetenek:

1. **Ağ haritası** (Scenario Lab'da her zaman açık bir panel, `core/topology.py:full_graph()`,
   `GET /panel/api/topology/graph/`): belirli bir senaryodan bağımsız, envanterdeki TÜM cihaz ve
   bağımlılıkları — kendi kritiklik renk şemasıyla (hangi senaryonun "etkilendi" işaretlemesinden
   ayrı) — olduğu gibi çizer.
2. **Öneri onayından ÖNCE öngörülen etki** (`core/actions.py:_predicted_impact`, `Action.predicted_impact`
   alanı): agent bir `block_ip`/`isolate_host` önerdiğinde, uygulanmadan önce aynı etki
   `whatif.isolate_host` ile dijital ikiz üzerinde hesaplanıp onay kartında gösterilir — "ajan bunu
   önerdi, ikizde test ettik, etkisi bu" denebilsin diye. Hedef envanterde bilinen bir cihaz değilse
   (ör. saldırganın kendi IP'si) bu KENDİSİ faydalı bir sonuçtur: "bilinen hiçbir cihazımız değil".
   Ön-simülasyon hata verirse önerinin kendisi asla engellenmez/gecikmez, alan yalnızca boş kalır.
3. **Senaryo 6 — Yanal hareket riski** (`simulate_what_if_lateral_movement_risk`,
   `whatif.lateral_movement_risk`): "bu cihaz ele geçirilirse saldırgan nereye sıçrayabilir?" —
   bağımlılık zincirinde BFS ile (varsayılan en fazla 3 adım) hangi cihazlara ulaşılabileceğini,
   kaçıncı adımda ve hangi kritiklikte olduklarını hesaplar. Yalnızca cihazın KENDİ GİDEN
   bağımlılıkları izlenir (zaten kurulu erişimin kötüye kullanılması varsayımı); CyberGuard'ın
   diğer What-If araçlarıyla aynı şekilde sohbetten de çağrılabilir.

Harita katmanlı çizilir: bir cihaz, bağımlı olduğu cihazların üstünde durur (istemciler ve yük
dengeleyici yukarıda, veritabanı ve kimlik doğrulama gibi herkesin dayandığı servisler en altta),
bağımlılığı olmayanlar ayrı bir son satırda. Cihaz sayısı arttıkça harita yazılar küçülmeden genişler.

**Örnek ağ (sunum ve deneme için).** Envanter boşken simülatörde gösterilecek bir şey olmaz; tek
komutla 19 cihazlık küçük bir şirket ağı yüklenebilir: güvenlik duvarı, VPN, yük dengeleyici, iki web
sunucusu, API, iki veritabanı, önbellek, kimlik doğrulama, DNS, e-posta, dosya, yedekleme, izleme,
sensör, iki iş istasyonu ve laboratuvardaki hedef makine (10.77.0.10). Yanında 33 servis, 19
bağımlılık (zorunlu/esnek), 18 güvenlik duvarı kuralı ve 7 gerçek CVE bulgusu (Log4Shell,
regreSSHion, HTTP/2 Rapid Reset…) gelir. Kurallar, her bağımlılığın trafiğine izin verecek şekilde
yazılmıştır (değerlendirme beyaz liste olduğu için).

```bash
docker compose exec backend python manage.py seed_demo_network          # yükle (tekrar çalıştırmak kopya üretmez)
docker compose exec backend python manage.py seed_demo_network --clear  # yalnızca örnek ağı sil
```

Eklenen cihazların ve kuralların açıklaması `[örnek ağ]` ile başlar; `--clear` yalnızca bunları
(ve bu cihazlara bağlı servis, bulgu ve bağımlılıkları) siler. Aynı ad ya da IP'de elle eklenmiş bir
cihaz varsa ona dokunulmaz, örnek ağdaki karşılığı atlanır. Panelin sandbox modu bundan
etkilenmez; o kendi gömülü demo verisini kullanır.

### Açıklanabilir Yapay Zekâ (XAI): "bu olay neden böyle sınıflandırıldı?"

Backend `./backend:/app` dışında hiçbir dosyaya (sensör/ml) erişemediği için, üç modelin matematiği
`backend/core/ml_explain_models.py` içinde (model JSON'ları `backend/core/ml_models/`'a kopyalanarak)
bire bir yeniden uygulandı — `shap`/`xgboost` gibi bir kütüphane eklenmedi, projenin elle yazılmış model
kültürüyle tutarlı kalsın diye (`core/explain.py`):

- **XGBoost — gerçek Shapley değerleri** (kaba kuvvetle hesaplanan, TreeSHAP DEĞİL — raporda/savunmada
  bu ayrım önemli): 7 özelliğin 2⁷=128 alt kümesi tek tek değerlendirilip ağırlıklı Shapley formülüyle
  birleştiriliyor; özelliğin "yok" sayılması ağacın kendi NaN yönlendirmesiyle yapılıyor. Margin
  (softmax öncesi) uzayında hesaplanıyor çünkü yalnızca orada toplanabilir (additivity).
- **Autoencoder — yeniden kurma hatasının özellik bazında tam dökümü**: MSE zaten özellik başına
  karelerin toplamı olduğu için yaklaşık değil, tam (exact) bir ayrıştırma.
- **LSTM — pencere duyarlılık analizi** (`lstm_window_sensitivity`): her pencere sırayla modelin
  kendi eğitim ortalamasından türetilmiş "nötr" bir pencereyle değiştirilip olasılıktaki düşüş
  ölçülüyor — yaklaşık (SHAP'taki gibi toplanabilirlik garantisi yok) ama deterministik ve
  kütüphanesiz. **Önemli kısıt**: bu analiz yalnızca BUNDAN SONRAKİ yeni olaylarda çalışır —
  `Event.lstm_sequence` alanı (sensör + `sensor/client.py` + backend `ingest.py` güncellemesiyle
  eklendi) olmadan önce üretilmiş eski olaylarda net bir "mevcut değil" hatası döner, asla uydurma
  bir sayı değil.

Erişim yüzeyleri:
- **CyberGuard aracı** (`agent_tools.explain_event_classification`, hem tekil-olay ajanında hem
  Analist/Müdahale modunda): yalnızca olayın 7 sayısal `FEATURES` değerini kullanır, ham/serbest metin
  alanları asla araç sonucuna sızmaz (`test_raw_non_feature_fields_never_reach_the_explanation`).
- **Panel**: olay ayrıntısı kartında model görüşü varsa (ve demo modunda değilse) **"Neden bu şekilde
  sınıflandırıldı?"** düğmesi çıkar (`GET /panel/api/explain/`); tıklanınca üç modelin katkısı
  gerçek sayılarla, ayrışan (pozitif/negatif) çubuklarla gösterilir.

### Incident (olay yönetimi)

Sensör aynı saldırgan için her 10 saniyelik pencerede yeni olay üretir. Bu olaylar tek bir **incident** altında toplanır
(`core/incidents.py`): aynı kaynak IP'nin açık incident'i varsa olay ona eklenir, yoksa yeni açılır. IP başına en fazla bir
açık incident vardır (veritabanında kısmi unique kısıt; eşzamanlı olaylar tek incident'te buluşur). Incident'in düzeyi, skoru ve
saldırı türü en yüksek riskli olaya göre tutulur.

- Yaşam döngüsü: Yeni → İnceleniyor → Onaylandı / Yanlış alarm → Çözüldü. "Yeni → İnceleniyor" (ajan çalışınca) ve
  hareketsizlikten "Çözüldü" otomatiktir; Onaylandı / Yanlış alarm / Çözüldü kararını yalnızca doğrulanmış ve `core.triage_incident` yetkili oturum
  panelden verir (Centrifugo RPC `ids:confirm_incident`, `ids:false_positive_incident`, `ids:resolve_incident`).
  Onay incident'i kapatmaz (açık kalır, sonra Çöz ile kapatılır); Yanlış alarm ve Çöz iki tıklamayla onaylanır. Kapalı
  incident'e karar verilemez (409); karar denetim kaydına (`confirm_incident` / `close_incident`) yazılır ve hareketsizlik
  kapanışı insan kararını ezmez. Karar bekleyen eylemlere dokunmaz: eylemler ayrı onay akışından geçer.
  Incident kapanınca olayları da kapanır: **Yanlış alarm** olayları `Yanlış alarm` (`dismissed`), **Çöz** ve hareketsizlik
  kapanışı olayları `Çözüldü` (`resolved`) yapar; etkilenen olay sayısı denetim kaydında `events_dismissed` /
  `events_resolved` olarak durur, yanlış alarm sayılmış olaya dokunulmaz. Onay olaylara dokunmaz (incident açık kalır).
  Sırada bekleyen bir inceleme bu durumları geri almaz. Panel, incident kartında
  kararı veren kişiyi (kullanıcı adı ya da "otomatik (hareketsizlik)") ve zamanını gösterir.
  Her insan kararı, karar anındaki **triage özetiyle** birlikte denetim kaydına yazılır (`detail.triage`: öneri, puan, güven,
  kanıt kodları ve ağırlıkları, incident'in o anki durumu/olay sayısı/riski). Böylece "karar anında bilinen kanıt + insan
  etiketi" çifti birikir (ileride ML için etiketli veri); hareketsizlik kapanışı (`system:idle`) etiket üretmez. Özet metin
  taşımaz ve canlı akışa gitmez.
- Son olaydan beri `INCIDENT_IDLE_SECONDS` (varsayılan 900) geçen açık incident'ler dakikada bir otomatik kapanır.
- Ajanın her incelemesi `AnalysisRun` olarak kaydedilir (ajan adı, durum, özet, süre). Hata metni kayda yazılmaz, yalnızca hata türü.
- Eylemler (`Action`) olay üzerinden incident'e bağlanır. Eski olaylar incident'siz kalır, hiçbir şey bozulmaz.
- Canlı akışta "Incident açıldı / kapandı" adımları görünür. Admin'de Incident ve AnalysisRun salt okunur listelenir.
- **Panelde Incident'ler kartı:** açık incident'ler (Açık / Karar bekleyen / Tümü anahtarı); kaynak IP'ye tıklayınca kaynak
  zaman çizelgesi, "Ayrıntı" ile incident kartı açılır (`GET /panel/api/incident/?id=`): durum, olay sayısı, ilk/son görülme,
  en yüksek risk, ajan incelemeleri (ajan, durum, not), olaylar ve eylemler. Liste ve açık kart `events:incidents` kanalından
  canlı güncellenir. Olayın ham `features` alanı hiçbir yanıtta yoktur; metinler yalnızca `textContent` ile basılır.

**Adım 18 — "Karar bekleyen" rozeti ve filtresi:** panelde onlarca incident birikince hangisinin hâlâ insan kararı (Onayla/
Yanlış alarm) beklediğini fark etmek zorlaştığı için eklendi. "Karar bekleyen" = durumu `new` ya da `investigating` olan
(yani `core/incidents.py:decide`'ın henüz çağrılmadığı) incident'ler — tam olarak `export_decisions`/`export_ml_features`'ın
henüz göremediği incident'lerle aynı küme. İki parça, ikisi de salt istemci-tarafı (yeni bir API/endpoint yok, incident'ler
zaten tamamı `incidentsMap`'te client-side tutuluyor):
1. "Incident'ler" sekme düğmesinde her zaman görünen küçük bir rozet (`#inc-pending-badge`), sayı sıfırsa gizlenir.
2. Incident'ler kartında "Açık"/"Tümü" yanına üçüncü bir hızlı-filtre düğmesi: "Karar bekleyen" (`#inc-pending`).
Rozet ve filtre, `renderIncidents()` her çağrıldığında (canlı akıştan her incident güncellemesinde) yeniden hesaplanır — ayrı
bir yenileme döngüsü yok. `"Karar bekleyen"` metni (`django.po`) ve `"Karar bekleyen incident yok."` / inc-sub özet cümlesi
(`djangojs.po`) için TR/EN çevirileri eklendi (`makemessages -d django` burada da "Kural ekle"den fuzzy kopyaladı, elle
düzeltildi — bkz. Adım 4'teki aynı uyarı).

### Başlangıç denetimi: örnek ve zayıf sırlar

`SENSOR_API_TOKEN`, `RT_PROXY_SECRET`, `RT_API_KEY` ve `DJANGO_SECRET_KEY` `.env.example`'daki "degistir-beni..." değerleriyle ya da
16 karakterden kısa bir değerle çalışıyorsa `manage.py check` / `runserver` uyarı verir (`core.W001`); `DJANGO_DEBUG=false`
iken hata verir (`core.E001`) ve uygulama başlamaz. Mesaj sırrın kendisini yazmaz, yalnızca adını. Boş bırakılan sır uyarı
üretmez: ilgili uç nokta zaten kapalıdır. Üretmek için: `python -c "import secrets; print(secrets.token_urlsafe(32))"`.
Sırrı değiştirince `docker compose restart backend centrifugo` (sensörde de aynı token olmalı).

### Karar verilerini dışa aktarma (ML için)

```
docker compose exec backend python manage.py export_decisions --out /app/kararlar.jsonl
docker compose exec backend python manage.py export_decisions --format csv --out /app/kararlar.csv
```

Her satır bir incident kararıdır: etiket (`attack` = Onayla, `false_positive` = Yanlış alarm), karar anındaki triage özeti
(öneri, puan, güven, kanıt kodu ağırlıkları; CSV'de `e_<kod>` sütunları) ve incident özeti. Çöz tek başına etiket sayılmaz
(`--include-unlabeled` ile `unlabeled` olarak eklenir). Aynı incident için birden çok etiketli karar varsa en sonuncusu
geçerlidir. Kaynak IP ve karar veren kullanıcı yazılmaz. Hareketsizlik kapanışı etiket üretmez. `./backend` konteynere
bağlı olduğu için dosya `backend/kararlar.jsonl` olarak görünür (`*.jsonl`/`*.csv` dosyalarını git'e ekleme).
`--since 2026-11-01` (ya da tam ISO an) yalnızca o tarihten sonraki kararları sayar; pencere dışındaki bir karar
hiç görülmediği için "en sonuncusu" da yalnızca bu pencere içinde değerlendirilir.

**Adım 17 — sensör modelleri için ham özellik dışa aktarımı:** yukarıdaki `export_decisions`
triage/korelasyon katmanının (kural tabanlı risk skorlaması) kanıt kodlarını dışa aktarır; XGBoost/
Autoencoder/LSTM'in KENDİ girdi özelliklerini (`core/ml_explain_models.py:FEATURES` — n_conns,
n_dst_ports, n_dst_hosts, fail_ratio, mean_duration, mean_bytes, top_port_share) içermez. Olası bir
sensör-modeli yeniden-eğitimi için bu ayrı bir komut:

```
docker compose exec backend python manage.py export_ml_features --out /app/ml_veri.csv
docker compose exec backend python manage.py export_ml_features --format jsonl --out /app/ml_veri.jsonl
```

Her satır bir olay: 7 ham özellik + model skorları (xgb/ae/lstm) + MITRE ATT&CK teknik kimliği
(varsa) + etiket (`attack`/`false_positive`). Etiket mantığı `export_decisions` ile **aynı kaynaktan**
gelir (`core/decision_export.py` — ikisi arasında iki ayrı "hangi karar geçerli" mantığı birbirinden
SAPMASIN diye tek yerde tutulur). 7 özelliğin hepsi sayısal olarak mevcut değilse (eski/eksik kayıt)
o olay atlanır ve atlanan sayısı stderr'e yazılır — uydurma değer üretilmez. Aynı `--since`/
`--include-unlabeled` seçenekleri geçerli; kaynak IP burada da yazılmaz.

**Bilinçli olarak YAPILMAYAN:** bu komut hiçbir modeli yeniden eğitmez/değiştirmez, yalnızca veriyi
toplar — laboratuvar ortamında gerçekte birikecek onaylı/yanlış-alarm örnek sayısı (muhtemelen
onlarca), XGBoost'u (binlerce CIC-IDS2017 satırıyla eğitilmiş) anlamlı şekilde yeniden eğitmek için
istatistiksel olarak yetersiz olabilir — bu yüzden burada "canlı, sürekli kendini güncelleyen" bir
döngü yerine, ileride tek seferlik/kontrollü bir deney (offline yeniden-eğitim + eski/yeni model
karşılaştırması) için veri hazırlığı olarak bırakıldı. Bu deney artık `ml/README.md`'de ML-13 olarak var:
bu komutun çıktısını (`ml_veri.csv`) girdi alıp eski/yeni modeli AYNI orijinal test setinde precision/
recall/F1 ile kıyaslar (`ml/retrain_with_feedback.py`). ML-14 (`ml/README.md`) bu üç sayıyı panelin
"Model değerlendirmesi" sekmesine de taşıdı (`ml/export_report.py --feedback`), geri bildirim yoksa gizlenir.

### Incident zaman çizelgesi (olay raporunun ilk küçük parçası)

```
docker compose exec backend python manage.py export_incident_timeline <incident_id>
docker compose exec backend python manage.py export_incident_timeline <incident_id> --format json
```

Bir incident'e bağlı olayları ve eylemleri zaman sırasına göre listeler (saldırı türü + ATT&CK teknik
kimliği, risk, durum). Yeni bir karar üretmez, yalnızca var olan kayıtları birleştirir (`core/incident_report.py`).
Tam olay raporu (zaman çizelgesi + öneri) için başlangıç noktası.

`stage_summary(incident)`: incident'te görülen farklı saldırı türlerini ilk görülme sırasına göre listeler
(korelasyonun ilk ipucu, örn. `port_scan -> brute_force`); birden fazla aşama varsa komut çıktısında da
gösterilir. "Bu bir zincir" demez, yalnızca sırayı gösterir — yorumu insan/ajan yapar.

### Triage (kanıt ve öneri)

Incident ayrıntı kartında **Triage** bölümü, "bu gerçek mi?" sorusu için kanıt toplar (`core/triage.py`). Kural tabanlı ve
deterministiktir, yalnızca kendi verimizi kullanır (dış servis yok); kart her açıldığında taze hesaplanır, saklanmaz.
Her kanıtın bir ağırlığı vardır (artı: saldırı yönünde, eksi: yanlış alarm yönünde, 0: bilgi); toplam puan bir **öneri**
üretir (Saldırı olası / Yanlış alarm olası / Belirsiz). Karar yine insanındır: öneri `decide`'ı tetiklemez.

- Kimlik: korumalı IP (güçlü yanlış alarm işareti), RFC1918 iç ağ (zayıf).
- Geçmiş: aynı IP daha önce yanlış alarm mı çıktı, "Saldırıyı onayla" dendi mi (denetim kaydından), tekrarlayan kaynak mı.
- Zincir: önce keşif (tarama, T1046) sonra kimlik bilgisi denemesi (brute force, T1110) varsa saldırı zinciri.
- Davranış: başarısız bağlantı oranı, farklı port/makine sayısı, ısrar, düşük hacim; yalnızca sayısal özelliklerden türetilir.
- Model riski ve engel sonrası etki (IP engellendikten sonra yeni olay geldi mi).

`Event.features` ve saldırı türü saldırgan kontrollü sayılır: çıktıya yalnızca sayıya çevrilmiş değerler ve sabit metinler girer,
serbest metin hiçbir zaman taşınmaz. API: incident ayrıntı yanıtında `triage` alanı. Dış tehdit istihbaratı ve hedefin
auth log'u (saldırı başarılı oldu mu) sonraki sürümlerde.

### İlişkili incident'ler ve MITRE zinciri (korelasyon, Faz C)

Incident ayrıntı kartında **İlişkili incident'ler** bölümü, aynı hedefe FARKLI bir kaynak IP'den, zaman bakımından
örtüşen diğer incident'leri listeler (`core/correlation.py:related_incidents`, varsayılan pencere
`CORRELATION_WINDOW_SECONDS=900`sn) — olası koordineli/ilişkili saldırı sinyali, kesin bir karar değil. Her satırda
MITRE ATT&CK teknik kimliği (varsa, `core/attck.py`) ve ilgili incident'i açan bir buton bulunur. Ayrıca **Zincir**
sütunu: bilinen tek MITRE zinciri (Discovery → Credential Access, yani önce tarama sonra kimlik bilgisi denemesi)
bu iki incident arasında DOĞRU sırada gerçekleştiyse işaretlenir — `core/triage.py`'nin aynı zinciri TEK incident
içinde (aynı IP) aradığı mantığın FARKLI IP'ler arasına genişletilmiş hali. Aynı fonksiyon CyberGuard aracı olarak
da sunulur (`get_related_incidents`). Kullanıcı/oturum bazlı korelasyon kapsam dışı (sensör Zeek tabanlı ağ akışı
görünürlüğüne dayanır, kimlik/oturum verisi toplanmaz).

### Tehdit Avcılığı (Threat Hunting, Adım 1-2)

CyberGuard'ın Analist modunda üç yeni salt okunur sorgu aracı (`core/hunting.py`): doğal dilden
yetkilendirilmiş, parametreli fonksiyonlara çeviri — ham SQL asla çalıştırılmaz.

- **`first_seen_sources(days=7)`**: son `days` gün içinde İLK KEZ görülen kaynak IP'leri döner
  (bu IP'nin EN ESKİ incident'i de pencerenin içindeyse) — yeni saldırgan altyapısı sinyali.
  Daha önce bilinen bir IP'nin pencerede yeni bir incident'i olması bunu SAYMAZ. Her sonuçta
  `incident_count` bu IP'nin TÜM zamanlardaki incident sayısıdır.
- **`night_hour_events(start_hour, end_hour, days=7)`**: son `days` gün içinde, YEREL saatle
  (`settings.TIME_ZONE`) `[start_hour, end_hour)` aralığına düşen, ZATEN eşiği aşmış ve
  kaydedilmiş olayları listeler (`start_hour > end_hour` ise aralık gece yarısını sarar, örn.
  22-06). Bu yeni bir gece-anomalisi MODELİ değildir — yalnızca mevcut kayıtları saate göre
  filtreler.
- **`similar_sources(source_ip, days=30, limit=10)`**: verilen kaynak IP'yle benzer saldırı
  DAVRANIŞI gösteren diğer kaynak IP'leri döner. "Benzerlik" ham bir ML mesafesi değil, üç
  gözlemlenebilir sinyalin toplamı (her bileşeni ayrı okunabilir): aynı BASKIN saldırı türü
  (+1.0), hedeflenen host kümesinin Jaccard örtüşmesi (+0-1), aynı BASKIN risk düzeyi (+0.25).
  En az bir ORTAK hedef VEYA aynı baskın saldırı türü paylaşmayan IP'ler hiç listelenmez (aksi
  halde hiçbir ortaklığı olmayan iki IP bile risk-düzeyi eşleşmesiyle "benzer" görünürdü).

Kapsam ve bilinçli sınır: sensör yalnızca `settings.RISK_LOW_THRESHOLD`'u aşan pencereleri olay
olarak kaydeder (bkz. `core/ingest.py`) — "normal" trafiğin tam bir taban çizgisi hiç tutulmaz.
Bu yüzden burada yalnızca ZATEN depolanmış (dolayısıyla zaten şüpheli) veri üzerinde anlamlı
sorular sorulabilir. DNS sorgu hacmi gibi sinyaller kapsam dışı: sensör Zeek `conn.log` tabanlı,
DNS görünürlüğü yok (ayrı bir sensör katmanı gerektirir — bkz. `sensor/zeek_reader.py`'nin jenerik
log okuyucusu, prensipte mümkün ama yeni özellik çıkarımı/kural/alım hattı ister).

### Bildirim (e-posta)

İnsan kararı bekleyen her **yeni** eylem için (aynı IP'ye tekrarlanan olaylar tek eylem, tek e-posta üretir) ve
korumalı bir hedef yüzünden reddedilen öneriler için e-posta gider. E-posta yalnızca haber verir: içinde onay
bağlantısı yoktur, karar paneldeki yetkili oturumdan gelir. Saldırgan kontrollü alanlar (olay özeti, log alıntıları)
e-postaya konmaz; saldırı türü ve hedef temizlenir.

- `NOTIFY_EMAIL_TO` boşsa bildirim kapalıdır. `EMAIL_HOST` boşsa e-posta gitmez, worker loguna yazılır.
- Gmail: `EMAIL_HOST=smtp.gmail.com`, `EMAIL_PORT=587`, `EMAIL_HOST_USER=<gmail adresin>`,
  `EMAIL_HOST_PASSWORD=<uygulama parolası>`. Normal şifre çalışmaz; Google hesabında 2 adımlı doğrulama açıkken
  "Uygulama parolaları"ndan üretilir (boşluksuz yaz).
- SMTP hatası ana akışı bozmaz: loglanır ve denetim kaydına `send_notification / failed` yazılır.
- Korumalı hedef reddi her pencerede tekrar edebileceği için aynı hedef için `NOTIFY_REFUSED_COOLDOWN_SECONDS`
  (varsayılan 900 sn) içinde yeniden e-posta gitmez.
- Ayarları denemek için (hatayı yutmaz, nedenini yazar):

```bash
docker compose exec backend python manage.py send_test_email
```

### Boru hattını sensör olmadan deneme

```bash
# Normal bir saldırgan IP'si: agent engel önerir, advise kademesinde onay bekler
docker compose exec backend python manage.py emit_test_event --ip 203.0.113.7 --risk 0.92
# Korumalı IP: eylem REFUSED olur, denetim kaydında görünür
docker compose exec backend python manage.py emit_test_event --ip 192.168.56.10 --risk 0.95
```

Admin'de Event, Action ve AuditLog'u kontrol et. `AUTO_REMEDIATION_MODE=dry_run` yapıp
`docker compose up -d` ile yeniden başlatınca aynı olayın otomatik "kuru çalıştırma" olduğunu görürsün.

### Testler

```bash
cd backend
pip install -r requirements.txt
python manage.py test --settings=config.settings_test   # 1090 test (3'ü atlanır), Postgres gerekmez
```

Sensör tarafı: `cd sensor && python3 -m pytest -q` (199 test).

Eşzamanlı öneri ve incident yarışlarının testleri (`core/tests_concurrency.py`, 3 test) yalnızca PostgreSQL'de çalışır, sqlite'ta
atlanır: `docker compose exec backend python manage.py test core.tests_concurrency`.

## Doğrulananlar ve doğrulanmayanlar

Gerçek Centrifugo 6.9.7 + PostgreSQL + Procrastinate worker + Chromium ile uçtan uca denendi:
connect/subscribe/rpc proxy sırları, refresh proxy'de Cookie iletimi ve iptal edilen oturumun
bağlantıyı kapatması, canlı olay/eylem akışı, onay/red/geri alma, korumalı IP'nin reddi ve
saldırgan kontrollü metinlerin (HTML/script) etkisiz kalması.

**Gerçek güvenlik duvarı, lab'da uçtan uca doğrulandı (24 Aralık 2026).** `RealFirewallBackend` + dar
yetkili `firewall_executor/` servisi (ayrıntı: o dizindeki README), lab ayaktayken
(`docker compose --profile lab-firewall up -d firewall-executor`, `FIREWALL_BACKEND=core.firewall.RealFirewallBackend`):

| Adım | Saldırgan 10.77.0.20 → hedef 10.77.0.10 | Normal 10.77.0.30 → hedef |
|---|---|---|
| Engelden önce | `nmap -p 22`: `open` | — |
| Engel (doğrudan arka uçla) | `iptables`: `DROP 10.77.0.20 /* ids-real-firewall-backend */`; `nmap`: `filtered`; ping %100 kayıp | ping %0 kayıp |
| Engel kaldırıldı | kural yok; `nmap`: `open` | — |
| Uçtan uca: Hydra SSH saldırısı → Zeek → sensör → ajan önerisi → panelde insan onayı | kural eklendi; `nmap`: `filtered` | — |
| Panelden "Geri al" | kural kalktı; `nmap`: `open` | — |

Doğrulama sırasında bulunan eksik: resmi `zeek/zeek` imajında `iptables` yoktu, yani gerçek engel daha önce
hiç uygulanamazdı; lab Zeek'i artık `lab/zeek/Dockerfile` ile (resmi imaj + iptables) kurulur. Ölçüt Zeek
değil hedefin yanıtıdır: Zeek paketleri iptables'tan önce yakaladığı için engelden sonra da denemeleri görür
(yanıtsız `S0` bağlantılar olarak). Sınırlılık: `docker.sock` bu servise host üzerinde geniş yetki verir
(bilinçli ödünleşim; üretimde ayrı bir host ya da RBAC sınırı gerekir). Gerçek ağ trafiği ve modeller tarafı
da denendi: laboratuvar (`lab/`: izole ağ, hedef, nmap/Hydra saldırganı, normal trafik, Zeek) çalıştırıldı,
17 Kasım 2026'da ilk ölçüm alındı, XGBoost ve autoencoder lab pencereleriyle dış doğrulandı (ML-4), 25 Kasım
2026'da canlı Zeek akışında `--follow --model` ile kural+model rozetleri gerçek zamanlı doğrulandı.

## Sonraki adımlar

1. **Tamamlandı:** Lab (izole Docker ağı, Zeek, `conn.log` → özellik çıkarma → `POST /api/events/`, ilk ölçüm
   17 Kasım 2026) ve sensör Kademe 1-8 (kural tabanlı skor, XGBoost, Autoencoder, LSTM — dördü de gerçek lab
   trafiğiyle dış doğrulandı). İskelet ve çalıştırma adımları [`lab/README.md`](lab/README.md)'de; sensör
   kademeleri [`sensor/README.md`](sensor/README.md)'de. Sensör `--follow` ile `conn.log`'u canlı izleyebilir.
2. **Tamamlandı:** Claude agent (`core/agent.py:ClaudeAgent`, Anthropic SDK, araç çağırma) — salt okunur
   sorgu araçlarının (`get_event`, `get_incident`, `get_incident_timeline`, `get_source_history`,
   `get_open_incidents`, `lookup_cve`, `explain_event_classification`) yanında `propose_action` da var.
   `AGENT_BACKEND=core.agent.ClaudeAgent` ile seçilir; varsayılan hâlâ `RuleAgent` (daha fazla gözlemden sonra
   değiştirilecek).
3. **Tamamlandı:** Cyber Digital Twin — ağ haritası, öneri onayından önce öngörülen etki, yanal hareket
   (lateral movement) senaryosu (yukarıdaki ilgili bölüm).
4. **Tamamlandı:** Açıklanabilir Yapay Zekâ (XAI) — XGBoost Shapley değerleri, Autoencoder hata dökümü,
   LSTM pencere duyarlılığı, CyberGuard açıklama aracı ve panel görünümü (yukarıdaki ilgili bölüm).
5. **Tamamlandı (24 Aralık 2026):** Gerçek güvenlik duvarı arka ucu — `RealFirewallBackend` +
   `firewall_executor/` servisi — lab'da kontrollü saldırıyla uçtan uca doğrulandı ("engelden sonra
   trafiğin durduğu" ölçütü; bkz. yukarıdaki "Doğrulananlar" tablosu).
