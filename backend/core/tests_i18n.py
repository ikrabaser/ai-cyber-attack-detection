"""TR-EN dil desteği: panel varsayılan olarak Türkçe render eder, dil seçici (POST
/i18n/setlang/) İngilizce'ye geçirir ve bu tercih çerez ile sonraki isteklerde kalıcı olur
(bkz. core/templates/core/panel.html: dil formu, config/urls.py: set_language + jsi18n).

Adım 1: başlık/sekmeler/üst KPI'lar gibi statik şablon metni.
Adım 2: Canlı görünüm sekmesi + tüm sekmelerde paylaşılan JS yardımcıları (STAGE, DETECTED_BY,
socTitles, akış listesi).
Adım 3: Olaylar sekmesi (filtre formu, tablo başlıkları, LEVEL/EVSTATUS, filtre hata mesajları) —
backend tarafındaki filtre doğrulama hataları da (core/event_filters.py) artık Django'nun
Python-tarafı gettext()'i ile LocaleMiddleware'in aktif dilini kullanıyor.
Adım 4: Incident'ler sekmesi (liste + ayrıntı paneli, triage, ilişkili incident'ler, ajan
incelemeleri) — core/incident_detail.py'deki hata mesajları da çevrildi.
Adım 5: Müdahaleler (actions) sekmesi (onay bekleyenler, eylemler tablosu, nedenler, dijital
ikiz özeti) + bu sırada Canlı görünüm sekmesinde (Adım 2'de kaçırılan) birkaç gerçek eksik
yakalandı ve düzeltildi: üst KPI etiketlerini JS'in sonradan sabit Türkçe metinle ezmesi,
ve ağ haritası kontrolleri (yerel/dünya haritası, demo, animasyon duraklat düğmeleri).
Adım 6: Analizler (analytics) sekmesi (zaman aralığı düğmeleri, dört grafiğin başlık/aria-label/
boş-durum metinleri, Chart.js veri etiketleri, grafik verisi alınamadı/Chart.js yüklenemedi hata
mesajları) — bucketLabel()'daki tarih/saat biçimlendirmesi de artık document.documentElement.lang'a
göre (fmtTime() ile aynı desen) locale seçiyor, önceden sabit 'tr-TR' kullanıyordu.
Adım 7: Model değerlendirmesi (ML) sekmesi — en büyük tek sekme: KPI'lar, 4 grafik, 2 karışıklık
matrisi, Autoencoder/Laboratuvar/H1/etiket gürültüsü tabloları ve açıklama metinleri, ML_CLASS/
ML_FEATURE/ML_TYPE/ML_NOTES sözlükleri. Bu sekmede de locale'e duyarlı sayı biçimlendirmesi
eklendi: `pct`/`pct2`/`f2`/`f3`/`pct3` artık ondalık ayracını (',' vs '.') dile göre seçiyor,
`toLocaleString('tr-TR')` çağrıları `mlLocale()`'a çevrildi — önceden İngilizce modda bile
Türkçe ondalık virgülü gösteriyordu (bkz. Adım 2'deki fmtTime() ve Adım 6'daki bucketLabel()
ile aynı hata ailesi). **Yeni bir i18n deseni keşfedildi/kullanıldı — msgid çakışması:** ML
sekmesinin "Yanlış alarm" (tablo başlığı, "False alarms" anlamında) ile Olaylar/Incident'ler
sekmelerinin "Yanlış alarm" (durum etiketi, "False positive" anlamında) AYNI Türkçe metin ama
FARKLI İngilizce çeviri gerektiriyor — gettext tek bir msgid'e tek çeviri bağlar, bu yüzden ikisi
çakışırdı (`msgfmt` "duplicate message definition" hatası verdi). Çözüm: `djangojs.po`'da
`msgctxt "ml_label_noise_table_header"` ile ayrı bir çeviri birimi tanımlandı, JS tarafında da
o tek yerde `gettext()` yerine `pgettext('ml_label_noise_table_header', 'Yanlış alarm')`
çağrıldı (Django'nun JS kataloğu `django.pgettext(context, msgid)`'i de destekliyor — bkz.
`django/views/templates/i18n_catalog.js`). Aynı Türkçe metin farklı bağlamlarda farklı anlama
geliyorsa bu desen tekrar kullanılabilir — ama yalnızca gerçekten gerektiğinde: gereksiz yere
her tekrarı `pgettext`'e çevirmek katalog bakımını zorlaştırır.
Adım 13: "Tüm kayıtlar" sekmesini çevirmeye başlarken, sekme-sekme yapılan tam metin taramasının
(panel.html'deki Türkçe karakter içeren statik HTML + JS literal'lerinin regex ile taranması)
Genel Bakış ("overview"/"all" sekmeleri) altındaki bir alt sistemi HİÇ kaçırdığı ortaya çıktı:
dünya haritası/yerel ağ paneli üstündeki uyarı-rozet-liste alanı (`soc-map-notice`, `soc-links`
özeti, `soc-grid` başlıkları KAYNAKLAR/SALDIRI TÜRLERİ/SON OLAYLAR + `soc-data-badge` demo/gerçek
rozeti, stage-foot risk legend'i, "Veriler bekleniyor…"), bir IP/bağlantıya tıklanınca açılan olay
ayrıntısı penceresi (`soc-event-dialog` — alan etiketleri Kaynak/Hedef/Zaman/Risk skoru/Incident/
Modelin görüşü/LSTM/Otomatik kodlayıcı, özet/ilişkili-olaylar başlıkları, XGBoost/Autoencoder/LSTM
"neden bu sınıf" açıklama paneli: `renderExplain`/`loadExplain`), ve tarayıcıda saklanan varlık
takma-adı penceresi (`soc-assets-dialog` — form etiketleri, doğrulama/durum mesajları: `socSaveAssets`/
`socRenderAssets`/`initSocV2`). Bunlara ek olarak Saldırı Tekrarı (Attack Replay, `replay-card`)
sekmesinin başlığı ve komut-satırı talimat paragrafları da — önceki adımların README notunun aksine —
hiç çevrilmemiş çıktı; bu adımda çevrildi. `loadSnapshot()`'taki oturum geçersiz banner'ı, "Son
başarılı veri alımı" senkron metni ve "Veri alınamadı" hata toast'ı da (Adım 2'de atlanmış, canlı
anlık görüntü her periyotta çağrıldığı için önemli) düzeltildi; aynı fonksiyondaki
`toLocaleTimeString('tr-TR')` sabit-locale hatası da (Adım 2/6/7'deki fmtTime/bucketLabel/mlLocale
deseniyle aynı aile) `document.documentElement.lang`'a çevrildi. **Kapsam kararları — sandbox (demo)
senaryo cihazlarının `role` alanı (`SL_DEMO_DEVICES`) çevrilmedi:** gerçek cihaz envanterindeki
`d.role` ekranda gösterilirken, demo cihazlarının `role` alanı hiçbir render fonksiyonunda
okunmuyor (ölü veri) — gösterilmeyen bir alanı çevirmenin faydası yok. CyberGuard arayüzü (floating
panel, hazır sorular, "Sohbetler" listesi, context-bar: Yüksek risk/Aktif engel/Onay bekleyen/
Kademe) yine bilinçli olarak kapsam dışı bırakıldı. Ayrıca önceki adımlardan kalma birkaç küçük
boşluk da bu adımda temizlendi: ML sekmesindeki bir grafik başlığının (`PortScan pencereleri: ...`)
hiç çevrilmemiş olması, ve `core/templates/core/panel.html` içinde daha önce `gettext()` ile
sarmalanmış ama `djangojs.po`'ya hiç eklenmemiş birkaç mesaj (`"🔎 Dijital ikiz: ..."` parametreli
sürümü, cihaz/kural silme onay mesajları, "Henüz hiç cihaz tanımlanmamış..." vb. — bunlar zaten
`gettext()` çağrısı olarak koddaydı, yalnızca katalog girdileri eksikti).
Adım 8: Varlık Yönetimi (assets) sekmesi — küçük ve sade bir sekme: KPI'lar (Varlık/Kritik
riskli cihaz/Açık bulgu/Aktif istismar), envanter tablosu başlıkları, ASSET_CRIT (Düşük/Orta/
Yüksek/Kritik msgid'leri ML ve LEVEL ile paylaşılıyor), "envanter alınamadı" hata mesajı.
Adım 9: MITRE ATT&CK Matrisi (attck) sekmesi — küçük bir sekme: intro paragrafı
({% blocktrans %}), tablo başlıkları (Taktik/Teknik/Durum — "Durum" Olaylar/Incident'ler ile
paylaşılıyor/Tetiklenme/Son görülme — "Son görülme" Incident'ler ile paylaşılıyor), üç KPI
(Tanınan teknik/Kapsanan teknik/Kapsama oranı), satır chip'leri (Henüz kapsanmıyor/Kapsanıyor/
Hiç tetiklenmedi), özet metni ve hata mesajı. core/attck.py'deki taktik adları (Discovery,
Credential Access, ...) ve teknik adları (Network Service Discovery, Brute Force, ...) MITRE'nin
resmi İngilizce terminolojisi — ML_TYPE'daki DDoS/Bot/Heartbleed gibi (Adım 7) dil-bağımsız
sabit terimler olarak bilerek çevrilmedi, her iki dilde de aynı kalıyor.
Adım 10: Zeek Log Analizi (loganalyzer) sekmesi — yükleme formu (conn.log/ssh.log etiketleri,
"Analiz et" düğmesi), sonuç tablosu başlıkları (Pencere/Skor/Nedenler yeni, Kaynak IP/Hedef/
Saldırı türü/Düzey diğer sekmelerle paylaşılıyor), KPI'lar (İncelenen pencere/Tetiklenen kural/
Pencere uzunluğu), boş durum ve hata mesajları. `det.attack_type` (olay/incident tablolarındaki
`e.attack_type` ile aynı desen) ve `det.reasons` (sensor/rules.py'nin ürettiği serbest metin,
core/rules.py'nin olay özetleriyle aynı aile) BİLEREK çevrilmedi — ikisi de projenin genelinde
zaten ham metin olarak gösteriliyor/kapsam dışı. **Backend tarafı da genişledi:**
`core/log_analysis.py`'deki `LogAnalysisError` mesajları (dosya eksik/çok büyük/okunamadı/boş)
artık `gettext()` ile çevriliyor — aynı `event_filters.py`/`incident_detail.py` deseni (Adım 3/4).
Adım 11: Kaynak incelemesi (sources — bir IP'ye tıklayınca açılan ayrıntı kartı) sekmesi: başlık/
kapat düğmesi, dört KPI (Olay/İlk görülme/Son görülme/En yüksek risk), zaman-risk grafiği (başlık,
aria-label, eşik çizgisi etiketleri, tooltip), olaylar ve ilgili eylemler tabloları, boş durum ve
hata mesajları. **Önceden var olan bir çeviri hatası düzeltildi:** "En yüksek risk" msgid'i (Adım 4'te
Incident ayrıntısı için eklenmişti) yanlışlıkla "High-risk events" olarak çevrilmişti — oysa her iki
kullanım yerinde de (incd-risk, src-risk) bu etiket bir SAYI (en yüksek risk SKORU) gösteriyor, olay
SAYISI değil; "Highest risk" olarak düzeltildi. `$('source-title')` için `gettext('Kaynak') + '
' + sourceIp` deseni kullanıldı (yeni bir "Kaynak %(ip)s" msgid'i açmak yerine var olan "Kaynak"
msgid'i + ham IP birleştirilerek) — ayraçsız birleştirmenin İngilizce ve Türkçede de doğal okunduğu
durumlarda bu daha az katalog girdisi gerektiriyor.
Adım 12: Senaryo Analizi (Scenario Lab / What-If) sekmesi — bugüne kadarki en büyük tek sekme
(ML'den sonra): başlık/KPI'lar, ağ haritası paneli (tg-panel, criticality legend'i), iki panelli
grid (senaryo yapılandırma formu — 6 senaryo seçeneği + koşullu alanlar; ağ etkisi grafiği —
etki-düzeyi legend'i), simülasyon sonuçları (KPI'lar, etki tablosu, aksiyon düğmeleri), son
simülasyonlar geçmişi, karşılaştırma paneli, ve Django Admin'e gitmeden envanter yönetimi
(cihaz/bağımlılık/firewall kuralı CRUD formları — 15 seçenekli rol listesi dahil). JS tarafında
`tgRenderGraph`/`slRenderGraph` (SVG ağ grafikleri), `wfRunScenario` (form gönderimi), `slImpactRows`
(etki tablosu satır etiketleri: Doğrudan/Dolaylı/Buna bağımlı/Kesilecek/vb.), `slBenefitLabel`,
`slScenarioLabel` (geçmiş/karşılaştırma listelerinde gösterilen senaryo özeti — interpolate ile),
ve üç envanter CRUD bölümünün tamamı (satır render, silme onayı, ekleme formu) çevrildi. **Kapsam
kararı — sandbox (demo) modunun `verdict.note`/`security_benefit.note` serbest metni BİLEREK
çevrilmedi:** `slDemoCompute()`'un ürettiği bu notlar, gerçek backend'in (core/whatif.py) ürettiği
aynı alanlarla TAMAMEN AYNI textContent hedefine yazılıyor (`sl-verdict-note`/`sl-benefit-note`) —
gerçek mod zaten kapsam dışı serbest metin sayıldığından (bkz. Adım 10'daki backend-free-text kararı),
demo modunu çevirip gerçek modu çevirmemek dil değişince tutarsız görünürdü; ikisi de Türkçe kalıyor.
Buna karşılık sandbox'ın KENDİ hata/durum mesajları (`cihaz bulunamadı: ...`, "henüz desteklenmiyor"
vb.) normal UI hata mesajı sayılıp çevrildi. CyberGuard'a gönderilen özet metni (`slCyberGuardAnalyze`)
de kullanıcıya gösterilmeyen bir LLM promptu olduğundan çevrilmedi (CyberGuard sohbeti zaten kapsam
dışı). SL_DEMO_* sabitlerindeki örnek (demo) veri — cihaz/bağımlılık/kural listeleri, geçmiş
etiketleri/zamanları — gerçek UI'yi birebir yansıtan tanıtım içeriği olduğundan (ML/assets'teki
gerçek veri gibi değil) normal statik metin gibi çevrildi.
Adım 14: "Tüm kayıtlar" (`data-soc-tab="all"`) sekmesinin kendisi son kez kontrol edildi —
`socShow()`/`initSoc()` incelemesi bu sekmenin KENDİ içeriği olmadığını doğruladı: yalnızca
diğer tüm sekmelerin bölümlerini aynı anda görünür yapıyor (`soc-off` sınıfını kaldırarak) ve
onların yükleme fonksiyonlarını (`loadMl`/`loadAssets`/`loadAttck`/`slActivate`) birlikte
tetikliyor — kendi başlık/alt başlığı (`socTitles.all`) zaten önceki adımda çevrilmişti. Bu
kontrol sırasında, Türkçe'ye özgü karakter içermedikleri için önceki regex taramalarının hiçbirinin
yakalayamadığı iki gerçek eksik bulundu: (1) `initSoc()`'taki canlı saat (`soc-clock`) elemanı
`new Date().toLocaleTimeString('tr-TR')` ile sabit Türkçe biçimde kalıyordu (Adım 2/6/7/13'teki
fmtTime/bucketLabel/mlLocale/loadSnapshot sabit-locale hatasıyla aynı aile — `document.documentElement.lang`'a
çevrildi); (2) Müdahaleler (actions) sekmesindeki `act()` fonksiyonunun (onayla/reddet/geri al
düğmeleri) kendi toast/hata mesajları hiç çevrilmemişti — aynı dosyadaki paralel Incident fonksiyonu
(`actOnIncident()`, Adım 4) `interpolate(gettext('Incident #%(id)s: %(status)s'), ...)` kalıbını
kullanırken, Adım 5'in "Müdahaleler sekmesi çevrildi" iddiasına rağmen `act()` hâlâ ham
``Eylem #${id}: ...`` şablon dizesi kullanıyordu — `gettext('canlı bağlantı yok')` çağrısı bile
eksikti (yalnızca incident versiyonunda vardı). Düzeltildi: aynı `interpolate(gettext(...))` kalıbına
çevrildi, yeni `"Eylem #%(id)s: %(status)s"`/`"Eylem #%(id)s: %(msg)s%(code)s"` msgid'leri eklendi
("tamam"/"hata" mevcut msgid'leri paylaşılıyor). **Ders:** salt Türkçe'ye özgü karakter (ç/ğ/ı/ö/ş/ü)
arayan bir regex taraması, "Eylem"/"tamam"/"hata" gibi ASCII-uyumlu Türkçe kelimeleri KAÇIRIR —
bu tür kelimeler için ayrıca bir kelime-listesi taraması da gerekir (bu adımda yazıldı ve
kullanıldı); salt diyakritik taraması "tamamlandı" sayılmamalı.
Adım 15: **Gerçek bir prod hatası** — kullanıcı canlı panelde TR/EN'e tıklayınca HİÇBİR ŞEY
olmadığını bildirdi (Adım 1-14'ün tüm çeviri içeriği doğru olsa bile). Kök neden i18n içeriğinde
değil, CSP'deydi: `core/views_panel.py`'deki `_csp()` fonksiyonu `"form-action 'none'"`
gönderiyordu — bu, tarayıcının TÜM form gönderimlerini (aynı origin dahil) engellemesine
sebep oluyor, panelin kendi dil-değiştirme formu (`action="{% url 'set_language' %}"`, aynı
origin'e POST) dahil. Kullanıcının DevTools konsolu tam olarak bunu gösterdi: "Sending form data
to '<URL>' violates ... form-action 'none'. The request has been blocked." — yani buton tıklanıyor
ama istek tarayıcı tarafında, Django'ya hiç ulaşmadan engelleniyor. Bu yüzden `docker compose
restart backend` ve sert yenileme (Ctrl+F5) hiçbir fark yaratmadı — sorun sunucuda/kataloglarda
değil, tarayıcı güvenlik politikasındaydı. **Neden hiçbir otomatik test bunu yakalayamadı:**
Django'nun test client'ı (`self.client.post(...)`) gerçek bir tarayıcı değildir ve CSP başlığını
HİÇ uygulamaz — `/i18n/setlang/`'a doğrudan POST atan tüm testler (yukarıdaki `LanguageSwitchTests`)
bu yüzden hep geçti, çünkü testler tarayıcının engelleme davranışını hiç simüle etmiyordu, yalnızca
backend'in POST'u doğru işlediğini doğruluyordu. Düzeltme: `form-action 'none'` → `form-action
'self'` (zaten `core/views_website.py`'de kullanılan desenle aynı) — böylece yalnızca aynı origin'e
giden form gönderimlerine izin veriliyor, başka bir origin'e form gönderimi hâlâ engelli (güvenlik
amacı korunuyor). Regresyonu bir daha yakalamak için yeni bir test eklendi:
`test_csp_allows_the_panels_own_language_switch_form_to_submit` — CSP başlığının `form-action
'self'` içerdiğini VE panelin dil formunun action'ının gerçekten aynı-origin bir path olduğunu
(`/i18n/setlang/`, mutlak/başka-origin bir URL değil) doğrudan kontrol ediyor. **Ders:** CSP gibi
yalnızca tarayıcı tarafında uygulanan güvenlik başlıkları için, Django test client'ının "istek
başarıyla işlendi" sonucu hiçbir şey kanıtlamaz — CSP başlığının içeriğinin kendisini (ve ilgili
form'un action'ının o politikayla uyumlu olduğunu) ayrıca doğrulamak gerekir.

Henüz kapsam dışı: CyberGuard (copilot sohbet) arayüzü, ve olay özetleri/triage kanıt metinleri
gibi backend'in serbestçe ürettiği metin (core/rules.py, core/triage.py, core/whatif.py/core/actions.py,
sensor/rules.py'nin ürettiği `reasons`/`attack_type`) — bunlar ayrı, çok daha büyük bir iş olarak
değerlendirilecek.
"""

from django.contrib.auth import get_user_model
from django.test import TestCase

User = get_user_model()


class LanguageSwitchTests(TestCase):
    def setUp(self):
        self.staff = User.objects.create_user("ops", password="x", is_staff=True)
        self.client.force_login(self.staff)

    def test_default_language_is_turkish(self):
        body = self.client.get("/panel/").content.decode()
        self.assertIn('<html lang="tr"', body)
        self.assertIn("Saldırı Tespit Paneli", body)
        self.assertIn("Canlı görünüm", body)

    def test_switching_to_english_translates_the_static_chrome(self):
        resp = self.client.post("/i18n/setlang/", {"language": "en", "next": "/panel/"})
        self.assertEqual(resp.status_code, 302)
        body = self.client.get("/panel/").content.decode()
        self.assertIn('<html lang="en"', body)
        self.assertIn("Attack Detection Panel", body)
        self.assertIn("Live view", body)
        self.assertIn("MITRE ATT&CK Matrix", body)
        self.assertIn("Live feed", body)  # flow-card başlığı ("Canlı akış")
        self.assertIn("Pause", body)      # flow-toggle düğmesinin varsayılan metni

    def test_language_choice_persists_across_requests_via_cookie(self):
        self.client.post("/i18n/setlang/", {"language": "en", "next": "/panel/"})
        # Aynı istemci, yeni bir istek: çerez taşınır, tekrar dil seçmeye gerek yok.
        body = self.client.get("/panel/").content.decode()
        self.assertIn("Attack Detection Panel", body)

    def test_invalid_language_code_is_rejected(self):
        resp = self.client.post("/i18n/setlang/", {"language": "de", "next": "/panel/"})
        body = self.client.get("/panel/").content.decode()
        self.assertIn("Saldırı Tespit Paneli", body)  # desteklenmeyen dil -> varsayılan (tr)

    def test_csp_allows_the_panels_own_language_switch_form_to_submit(self):
        # Gerçek regresyon (Adım 15): panelin CSP'si "form-action 'none'" idi — tarayıcı bunu TÜM
        # form gönderimlerine uygular, kendi TR/EN formumuz (action="{% url 'set_language' %}",
        # aynı origin) dahil. Sonuç: kullanıcı EN'e tıklıyor, Django hiç haberdar olmuyor bile
        # (istek tarayıcıda engelleniyor, konsola "violates ... form-action 'none'" düşüyor) — panel
        # sonsuza kadar Türkçe kalıyor. Django test client CSP'yi UYGULAMADIĞI için (gerçek bir
        # tarayıcı değil) önceki adımların hiçbiri bunu yakalayamadı: /i18n/setlang/'a doğrudan POST
        # atan testler (yukarıdaki gibi) hep geçti, çünkü test client tarayıcının CSP politikasını
        # hiç devreye sokmuyor. Bu yüzden burada CSP başlığının kendisini doğruluyoruz.
        resp = self.client.get("/panel/")
        csp = resp["Content-Security-Policy"]
        self.assertIn("form-action 'self'", csp)
        self.assertNotIn("form-action 'none'", csp)
        # Formun action'ı da gerçekten same-origin bir path olmalı (mutlak/başka origin olursa
        # 'self' bile engeller) — set_language URL'i göreli bir path üretir.
        body = resp.content.decode()
        self.assertIn('<form action="/i18n/setlang/" method="post"', body)

    def test_events_tab_static_chrome_translates(self):
        self.client.post("/i18n/setlang/", {"language": "en", "next": "/panel/"})
        body = self.client.get("/panel/").content.decode()
        self.assertIn("Event filters", body)
        self.assertIn("Source IP (prefix)", body)
        self.assertIn("Medium and above", body)
        self.assertIn("No events yet.", body)

    def test_incidents_tab_static_chrome_translates(self):
        self.client.post("/i18n/setlang/", {"language": "en", "next": "/panel/"})
        body = self.client.get("/panel/").content.decode()
        self.assertIn('id="inc-title">Incidents ', body)
        self.assertIn("Related incidents", body)
        self.assertIn("Shared target", body)
        self.assertIn("No incidents yet.", body)
        self.assertIn("No actions for this incident.", body)
        self.assertIn("Pending decision", body)  # Adım 18: üçüncü segmented-button (inc-pending)

    def test_pending_decision_badge_and_filter_render_regardless_of_language(self):
        # Adım 18: nav sekmesindeki rozet (inc-pending-badge) ve üçüncü segmented-button
        # (inc-pending) — JS tarafından doldurulur/aktifleştirilir, ama DOM iskeleti dilden
        # bağımsız aynı olmalı.
        body = self.client.get("/panel/").content.decode()
        self.assertIn('<span id="inc-pending-badge" class="chip warn" hidden></span>', body)
        self.assertIn('id="inc-pending" aria-pressed="false"', body)

    def test_actions_tab_static_chrome_translates(self):
        self.client.post("/i18n/setlang/", {"language": "en", "next": "/panel/"})
        body = self.client.get("/panel/").content.decode()
        self.assertIn("Pending approval actions", body)
        self.assertIn("the decision is yours", body)
        self.assertIn("Time remaining", body)
        self.assertIn("No actions yet.", body)
        self.assertIn("LOCAL NETWORK / SCHEMATIC VIEW", body)
        self.assertIn("World map", body)

    def test_analytics_tab_static_chrome_translates(self):
        self.client.post("/i18n/setlang/", {"language": "en", "next": "/panel/"})
        body = self.client.get("/panel/").content.decode()
        self.assertIn(">Overview <small", body)
        self.assertIn("Time range", body)
        self.assertIn("1 hour", body)
        self.assertIn("24 hours", body)
        self.assertIn("7 days", body)
        self.assertIn("Events over time (by level)", body)
        self.assertIn("Attack types", body)
        self.assertIn("Top event-generating sources (color: highest risk)", body)
        self.assertIn("Action statuses", body)
        self.assertIn("No events in this range", body)
        self.assertIn("No actions in this range", body)

    def test_ml_tab_static_chrome_translates(self):
        self.client.post("/i18n/setlang/", {"language": "en", "next": "/panel/"})
        body = self.client.get("/panel/").content.decode()
        self.assertIn('id="ml-title">Model evaluation', body)
        self.assertIn("This tab shows an <b>offline</b> evaluation, not live traffic", body)
        self.assertIn("Precision: how often the alert is right", body)
        self.assertIn("Confusion matrices (test): row is true class, column is prediction", body)
        self.assertIn("Comparison at equal false-alarm rate (H1)", body)
        self.assertIn("Caught attack rate [95% confidence interval]", body)
        self.assertIn("Retraining with panel feedback: old vs new model", body)  # Adım 19/ML-14
        self.assertIn("Notes on reading this", body)

    def test_ml_retrain_feedback_dom_skeleton_renders_regardless_of_language(self):
        # Adım 19/ML-14: ml-retrain-kpis ve iki karışıklık-matrisi tablosu JS tarafından
        # doldurulur (d.retrain_feedback varsa), ama DOM iskeleti dilden bağımsız aynı olmalı.
        body = self.client.get("/panel/").content.decode()
        self.assertIn('<div class="kpis" id="ml-retrain-kpis"></div>', body)
        self.assertIn('<table id="ml-cm-retrain-old"', body)
        self.assertIn('<table id="ml-cm-retrain-new"', body)

    def test_assets_tab_static_chrome_translates(self):
        self.client.post("/i18n/setlang/", {"language": "en", "next": "/panel/"})
        body = self.client.get("/panel/").content.decode()
        self.assertIn('id="assets-title">Asset Management', body)
        self.assertIn("Asset inventory", body)
        self.assertIn(">Device<", body)
        self.assertIn(">Criticality<", body)
        self.assertIn("Operating system", body)
        self.assertIn("Active exploit (KEV)", body)
        self.assertIn("No devices recorded.", body)

    def test_attck_tab_static_chrome_translates(self):
        self.client.post("/i18n/setlang/", {"language": "en", "next": "/panel/"})
        body = self.client.get("/panel/").content.decode()
        self.assertIn('id="attck-title">MITRE ATT&CK Matrix', body)
        self.assertIn("MITRE ATT&CK tactic coverage", body)
        self.assertIn(">Tactic<", body)
        self.assertIn(">Technique<", body)
        self.assertIn(">Triggers<", body)
        self.assertIn("the sensor RECOGNIZES", body)

    def test_loganalyzer_tab_static_chrome_translates(self):
        self.client.post("/i18n/setlang/", {"language": "en", "next": "/panel/"})
        body = self.client.get("/panel/").content.decode()
        self.assertIn('id="loganalyzer-title">Zeek Log Analyzer', body)
        self.assertIn(">Analyze<", body)
        self.assertIn(">Window<", body)
        self.assertIn(">Score<", body)
        self.assertIn(">Reasons<", body)
        self.assertIn("No rule was triggered.", body)
        self.assertIn("READ-ONLY feature", body)

    def test_source_tab_static_chrome_translates(self):
        self.client.post("/i18n/setlang/", {"language": "en", "next": "/panel/"})
        body = self.client.get("/panel/").content.decode()
        self.assertIn('id="source-title" tabindex="-1">Source<', body)
        self.assertIn('id="source-close">Close<', body)
        self.assertIn(">First seen<", body)
        self.assertIn(">Highest risk<", body)
        self.assertIn("Risk over time (dashed lines are thresholds)", body)
        self.assertIn("No events for this source", body)
        self.assertIn("Actions related to this source", body)
        self.assertIn("No actions for this source.", body)

    def test_scenario_lab_tab_static_chrome_translates(self):
        self.client.post("/i18n/setlang/", {"language": "en", "next": "/panel/"})
        body = self.client.get("/panel/").content.decode()
        self.assertIn("Security Operations / Simulation", body)
        self.assertIn(">Network assets<", body)
        self.assertIn(">Saved scenarios<", body)
        self.assertIn(">High-risk scenarios<", body)
        self.assertIn("<h3>Network map <small", body)
        self.assertIn(">Scenario configuration<", body)
        self.assertIn("What if I close a port?", body)
        self.assertIn("Where would it spread if this device were compromised?", body)
        self.assertIn(">Run simulation<", body)
        self.assertIn(">Network impact<", body)
        self.assertIn("Recent simulations <small", body)
        self.assertIn("No scenarios saved yet.", body)
        self.assertIn("without going to Django Admin", body)
        self.assertIn("+ Add device<", body)
        self.assertIn("No devices yet.", body)
        self.assertIn("+ Add dependency<", body)
        self.assertIn("+ Add rule<", body)
        self.assertIn("No firewall rules yet.", body)

    def test_overview_map_dialogs_and_replay_tab_translate(self):
        self.client.post("/i18n/setlang/", {"language": "en", "next": "/panel/"})
        body = self.client.get("/panel/").content.decode()
        # World map legend/notice/grid (Overview/"all" tabs) — missed by every earlier step.
        self.assertIn("HISTORICAL + LIVE RECORDS", body)
        self.assertIn(">High risk<", body)
        self.assertIn(">Medium risk<", body)
        self.assertIn(">Low risk<", body)
        self.assertIn("Waiting for data…", body)
        self.assertIn("Browse connections as a list", body)
        self.assertIn(">SOURCES<", body)
        self.assertIn(">ATTACK TYPES<", body)
        self.assertIn("RECENT EVENTS <span", body)
        self.assertIn("/ REAL DATA", body)
        # Event-detail dialog (soc-event-dialog)
        self.assertIn("EVENT DETAIL", body)
        self.assertIn("Connection detail", body)
        self.assertIn("Close event detail", body)
        self.assertIn("EVENT / AGENT SUMMARY", body)
        self.assertIn("RECENT EVENTS FOR THE SAME SOURCE AND TARGET", body)
        # Asset-naming dialog (soc-assets-dialog)
        self.assertIn("DISPLAY SETTINGS", body)
        self.assertIn(">IP / target name<", body)
        self.assertIn(">Display name<", body)
        # Attack Replay tab — previously (incorrectly) believed to already be done since step 1-2.
        self.assertIn('id="replay-title">Attack Replay', body)
        self.assertIn("To watch the file continuously as if streaming live", body)


class BackendErrorMessageTests(TestCase):
    """Olay filtresi doğrulama hataları (core/event_filters.py) artık Python-tarafı gettext()
    ile çevriliyor — LocaleMiddleware'in ayarladığı aktif dile göre."""

    def setUp(self):
        self.staff = User.objects.create_user("ops2", password="x", is_staff=True)
        self.client.force_login(self.staff)

    def test_filter_error_is_turkish_by_default(self):
        resp = self.client.get("/panel/api/events/", {"min_level": "nope"})
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(resp.json()["error"], "geçersiz düzey")

    def test_filter_error_is_english_after_language_switch(self):
        self.client.post("/i18n/setlang/", {"language": "en", "next": "/panel/"})
        resp = self.client.get("/panel/api/events/", {"min_level": "nope"})
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(resp.json()["error"], "invalid level")

    def test_incident_not_found_error_is_turkish_by_default(self):
        resp = self.client.get("/panel/api/incident/", {"id": "999999"})
        self.assertEqual(resp.status_code, 404)
        self.assertEqual(resp.json()["error"], "incident bulunamadı")

    def test_incident_not_found_error_is_english_after_language_switch(self):
        self.client.post("/i18n/setlang/", {"language": "en", "next": "/panel/"})
        resp = self.client.get("/panel/api/incident/", {"id": "999999"})
        self.assertEqual(resp.status_code, 404)
        self.assertEqual(resp.json()["error"], "incident not found")

    def test_system_decider_label_is_translated(self):
        # decider_label()'daki SYSTEM_DECIDERS artık bir fonksiyon (modül yüklenirken değil,
        # her çağrıda aktif dile göre çevrilsin diye) — bunu burada doğrudan test ediyoruz.
        from core.incident_detail import decider_label

        self.assertEqual(decider_label("system:idle"), "otomatik (hareketsizlik)")
        from django.utils import translation

        with translation.override("en"):
            self.assertEqual(decider_label("system:idle"), "automatic (idle)")

    def test_log_analysis_error_is_translated(self):
        # core/log_analysis.py: LogAnalysisError mesajları artık gettext() ile çevriliyor
        # (Adım 9/10). analyze(None) dosya I/O'suna hiç girmeden hemen bu hatayı fırlatır,
        # bu yüzden burada doğrudan çağırıp translation.override ile test ediyoruz.
        from core.log_analysis import LogAnalysisError, analyze

        with self.assertRaises(LogAnalysisError) as cm:
            analyze(None)
        self.assertEqual(str(cm.exception), "conn.log dosyası gerekli.")

        from django.utils import translation

        with translation.override("en"):
            with self.assertRaises(LogAnalysisError) as cm:
                analyze(None)
            self.assertEqual(str(cm.exception), "conn.log file is required.")


class JavaScriptCatalogTests(TestCase):
    def test_catalog_is_reachable_without_login(self):
        # Panelin JS'i gettext()/ngettext() için buna ihtiyaç duyar; oturum açmamış bir
        # istemci bile (panel sayfasının kendisi zaten staff-only) kataloğu okuyabilmeli,
        # aksi halde panel-js hiç yüklenmeden patlar.
        resp = self.client.get("/jsi18n/")
        self.assertEqual(resp.status_code, 200)
        self.assertIn("gettext", resp.content.decode())

    def test_catalog_contains_the_actual_js_translations_in_english(self):
        # "gettext" kelimesinin geçmesi sadece sarmalayıcı kodun yüklendiğini gösterir;
        # asıl çeviri verisinin (djangojs domain) katalogda olup olmadığını KANITLAMAZ.
        # Bu yüzden burada gerçek bir çeviriyi arıyoruz (panel.html'deki JS: STAGE dict,
        # flow-toggle metni) — jsi18n.po dosyası django yerine djangojs domain'inde
        # tutulmazsa bu test başarısız olur.
        self.client.post("/i18n/setlang/", {"language": "en", "next": "/panel/"})
        body = self.client.get("/jsi18n/").content.decode()
        self.assertIn("Resume", body)   # "Devam et"
        self.assertIn("Sensor", body)   # STAGE["ingest"]
        self.assertIn("Confirm attack", body)  # incidents tab button
        self.assertIn("Roll back", body)  # actions tab button
        self.assertIn("last 24 hours", body)  # analytics tab stats-sub
        self.assertIn("False alarms", body)  # ml tab label-noise table header (pgettext)
        self.assertIn("False positive", body)  # events/incidents status label (plain gettext, same TR source text)
        self.assertIn("Critical-risk devices", body)  # assets tab KPI label
        self.assertIn("Never triggered", body)  # attck tab chip label
        self.assertIn("Windows examined", body)  # loganalyzer tab KPI label
        self.assertIn("protected IP, cannot be blocked", body)  # sources tab flag
        self.assertIn("Could not load network map", body)  # scenario lab tg-panel error
        self.assertIn("Last successful data fetch", body)  # loadSnapshot() soc-sync text
        self.assertIn("Could not fetch data", body)  # loadSnapshot() toast on failure
        self.assertIn("Model's opinion", body)  # soc-event-dialog field label (socRenderDrawer)
        self.assertIn("No custom name defined yet.", body)  # soc-assets-dialog empty state
        self.assertIn("Action #%(id)s: %(status)s", body)  # act() success toast (approve/reject/rollback)
        self.assertIn("no live connection", body)  # act()'s own "canlı bağlantı yok" Error (was untranslated)
        self.assertIn("pending decision", body)  # Adım 18: inc-sub özeti (%(pending)s karar bekliyor)
        self.assertIn("No incidents are pending a decision.", body)  # Adım 18: inc-pending boş durum
        self.assertIn("Usable feedback", body)  # Adım 19/ML-14: ml-retrain KPI etiketi
        self.assertIn("feedback macro-F1", body)  # Adım 19/ML-14: ml-retrain KPI etiketi ("·" JSON'da \u00b7 olarak kaçar)
        self.assertIn("testing it on its own memorization", body)  # Adım 19/ML-14: ml-retrain-note metni

    def test_catalog_stays_turkish_when_language_not_switched(self):
        body = self.client.get("/jsi18n/").content.decode()
        self.assertNotIn("Resume", body)
