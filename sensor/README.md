# Sensör katmanı

Trafikten (Zeek) olay üretip backend'e (`POST /api/events/`) gönderecek parça. Kademe kademe
ilerliyoruz; her kademede çalışan ve anlaşılır bir şey var.

| Kademe | Konu | Durum |
|---|---|---|
| 1 | Zeek `conn.log` okumak | tamam |
| 2 | Özellik çıkarma (zaman penceresi başına sayılar) | tamam |
| 3 | Kural tabanlı skor → backend → panel | **tamam** |
| 4 | Lab + gerçek saldırılar, etiketli veri | **tamam** (`lab/` çalıştırıldı, ilk ölçüm 17 Kasım 2026) |
| 5 | XGBoost | **tamam** |
| 6 | Autoencoder | **tamam** |
| 7 | Karar tablosu ve eşikler | **tamam** |
| 8 | LSTM (dördüncü sinyal) | **tamam** |

## Kademe 1: conn.log nedir?

Zeek ağ trafiğini dinler ve **her bağlantı için tek satırlık bir özet** yazar: `conn.log`. İçerik
(paket içeriği) değil, bağlantının "künyesi". Modellerimizin girdisi bu künyelerden türeyecek.

Önemli alanlar:

| Alan | Anlamı |
|---|---|
| `ts` | Bağlantının başladığı an (Unix zamanı) |
| `id.orig_h` / `id.orig_p` | Bağlantıyı başlatanın IP'si ve portu |
| `id.resp_h` / `id.resp_p` | Cevap verenin IP'si ve portu (hedef servis) |
| `proto`, `service` | `tcp`/`udp`; Zeek'in tanıdığı servis (`http`, `ssh`, `dns`...) |
| `duration` | Bağlantı süresi (sn). Cevap gelmediyse boş (`-`) |
| `orig_bytes` / `resp_bytes` | Kaynağın / hedefin gönderdiği veri miktarı |
| `conn_state` | Bağlantı nasıl sonlandı (aşağıda) |
| `history` | TCP bayrak geçmişi (S=SYN, h=SYN-ACK, A=ACK, D=veri, F=FIN, R=RST; büyük harf=kaynak) |
| `orig_pkts` / `resp_pkts` | Paket sayıları |

`conn_state` saldırı ayırt etmede çok işe yarar: port taraması çok sayıda `REJ` (port kapalı) ve
`S0` (cevap yok) üretir; normal trafik çoğunlukla `SF`'dir.

## Dene

Python 3 yeterli, kurulum yok:

```bash
cd sensor
python read_conn_log.py sample/conn.log          # özet
python read_conn_log.py sample/conn.log -n 60    # ilk 60 kaydı göster
python -m unittest                               # testler
```

`sample/conn.log` **sentetik**: Zeek'in gerçek biçiminde elle kurgulanmış 3 dakikalık bir senaryo.

- 0-180. sn: `192.168.56.50` normal istemci (web + DNS, bir de meşru SSH oturumu)
- 60. sn: `192.168.56.200` saldırgan, `web-01`'e 40 portluk SYN taraması
- 90-150. sn: aynı saldırgan `web-01:22`'ye SSH brute force (saniyede ~1 deneme)

Çıktıda saldırganın bağlantı ve port sayısının normal istemciden ne kadar farklı olduğuna bak.
Ama dikkat: tarama ile brute force **aynı IP'den**, bu yüzden "IP başına toplam" ikisini ayıramıyor.
Kademe 2'nin konusu tam olarak bu: zamanı pencerelere bölüp her pencere için ayrı sayılar çıkarmak.

## Kademe 2: pencere başına özellikler

Tek bir bağlantı çoğu zaman masum görünür; saldırı, aynı kaynağın kısa sürede yaptığı
bağlantıların **toplu davranışında** belli olur. Bu yüzden kayıtları **(kaynak IP, 10 sn'lik pencere)**
çiftine göre gruplayıp her grup için 7 sayı hesaplıyoruz. Bir grup = modelin göreceği bir örnek (satır).

| Özellik | Anlamı | Neyi ele verir |
|---|---|---|
| `n_conns` | pencerede bağlantı sayısı | hız: tarama ve brute force çok bağlantı kurar |
| `n_dst_ports` | farklı hedef port sayısı | port taraması |
| `n_dst_hosts` | farklı hedef makine sayısı | ağ taraması (şimdilik hep 1-2) |
| `fail_ratio` | başarısız bağlantı oranı (`S0`, `REJ`, `RSTOS0`, `RSTRH`) | tarama çok başarısız bağlantı üretir |
| `mean_duration` | ortalama süre (cevap yoksa 0 sayılır) | taramada ~0, brute force'ta ~1,5 sn |
| `mean_bytes` | bağlantı başına ortalama bayt | veri akmayan bağlantılar |
| `top_port_share` | en çok vurulan porta düşen pay | brute force: hep aynı port (%100) |

```bash
python extract_features.py sample/conn.log                 # tabloyu göster
python extract_features.py sample/conn.log -w 5            # 5 sn'lik pencereler
python extract_features.py sample/conn.log --csv out.csv   # CSV'ye yaz (Kademe 5'te XGBoost'un eğitiminde kullanıldı)
```

### Çıktıyı okumak

Örnek çıktıda (25 satır) üç farklı "parmak izi" var:

| Kim | bağl. | port | başarısız | süre | port payı | Yorum |
|---|---|---|---|---|---|---|
| normal istemci | 2-5 | 2 | %0 | 0,1-0,8 sn | %40-67 | dns + http, sakin |
| saldırgan, 12:01:00 | **40** | **40** | **%95** | 0 | %2 | port taraması |
| saldırgan, 12:01:30 ve sonrası | **9-11** | **1** | %0 | ~1,5 sn | **%100** | SSH brute force |

Kademe 1'de aynı IP'den geldiği için ayıramadığımız tarama ile brute force artık tablonun farklı
sütunlarında ayrışıyor: taramayı `n_dst_ports` ve `fail_ratio`, brute force'u `top_port_share` ve
`n_conns` ele veriyor. Modeller (XGBoost, Autoencoder, LSTM) bu ayrımı kendileri öğrendi.

Dikkat edilecek iki nokta:

- **Ortalama aykırı değerlerden etkilenir.** 12:00:30 penceresinde normal istemcinin meşru, uzun
  SSH oturumu `mean_duration`'ı 9,5 sn'ye çıkarıyor ve 3 porta dokunmuş görünüyor. Böyle durumlar
  yanlış alarmın tohumudur; gerçek veride bunları görüp özellikleri iyileştireceğiz.
- **Aynı fonksiyon her yerde.** Eğitimde de canlıda da özellikler `features.py` ile hesaplanır.
  İki yerde farklı hesaplanırsa model canlıda öğrendiğini tanıyamaz.

Sabit pencerelerin bir zayıflığı: sınırda başlayan bir saldırı iki pencereye bölünür. Kayan pencere
bunu çözer; şimdilik basit tutuyoruz.

## Kademe 3: kural tabanlı skor → backend → panel

Modeller gelmeden önce hattı uçtan uca kuruyoruz. Karar verici şimdilik elle yazılmış, okunabilir
**iki kural** (`rules.py`); modeller geldiğinde aynı hatta takılacak ve kurallar onlar için kıyas noktası olacak.

| Kural | Ne zaman tetiklenir | Temel skor |
|---|---|---|
| `port_scan` | pencerede ≥ 10 farklı port | 0,55 + 0,25 × port bolluğu + 0,20 × başarısız oran |
| `brute_force` (bağlantı) | ≥ 8 bağlantı, ≥ %90'ı aynı giriş servisine (SSH, RDP, FTP, Telnet, VNC) | 0,50 + 0,20 × bağlantı bolluğu |
| `brute_force` (parola) | pencerede ≥ 10 **başarısız SSH parola denemesi** (Zeek `ssh.log`) | 0,60 + 0,20 × deneme bolluğu (30 denemede tam) |

İki brute force kanıtından yüksek skorlu olan kullanılır. İkincisi laboratuvarda gerekti: Hydra bir SSH
bağlantısından 5 parola dener (`ssh.log`'da `auth_attempts=5`), 202 sn'lik koşu `conn.log`'da yalnızca 21
bağlantı olarak göründü ve 10 sn'de en çok 5 bağlantı verdi. Bağlantı sayan kural (eşik 8) bunu hiç
yakalamadı; parola denemelerini doğrudan sayan kural yakalar.

**`ssh.log` nasıl kullanılır:** `conn.log`'un yanında `ssh.log` varsa otomatik okunur (`--ssh-log YOL` ile
başka dosya, `--no-ssh` ile kapatma). Başarısız deneme = `auth_attempts`, bağlantı başarıyla bittiyse bir
eksiği (son deneme doğruydu). Toplam, pencerenin `ssh_failed_auth` alanına yazılır. Bu alan **modelin girdisi
(FEATURES) değildir**, yalnızca kurallara ve olay ayrıntısına gider: model sütunları sabit kalır, ayrıca
CIC-IDS2017'de karşılığı yok. ssh.log yokken alan 0'dır ve davranış eskisiyle aynıdır.

**Israr (persistence) bonusu:** Tek pencere zayıf kanıt olabilir (brute force'un ilk penceresi 0,53).
Aynı kaynakta aynı kural tekrar tetiklenirse her tekrar +0,10 ekler (en fazla +0,40). Tekrarlar peş peşe
olmak zorunda değil: iki tetiklenme arasında o kaynaktan hiç kayıt gelmeyen en çok 9 pencere (90 sn) geçebilir.
Neden: Hydra bağlantıyı 9-40 sn açık tutar ve Zeek bağlantıyı **başladığı** pencereye yazar; lab'daki 200 sn'lik
koşu 40-60 sn arayla 5 ayrı patlama gibi göründü ve ardışıklık isteyen zincir hiç kurulmadı (4 pencere de 0,70'te
kaldı). Araya o kaynaktan kuralı tetiklemeyen bir kayıt girerse (kaynak o pencerede başka türlü davrandı) zincir
yine kopar. Böylece saldırı sürdükçe risk tırmanır. Düzey eşikleri backend'le aynı yuvarlamayla (4 hane) hesaplanır.

Kurallar bilerek `mean_duration`'a bakmaz (Kademe 2'deki 9,5 sn'lik aykırı değer yüzünden).

```bash
python detect.py sample/conn.log                         # tespitleri göster, hiçbir şey göndermez
export SENSOR_API_TOKEN=...                              # backend .env'deki ile aynı
python detect.py sample/conn.log --send                  # backend'e gönder
python detect.py sample/conn.log --send --delay 1        # 1 sn arayla, panelde canlı izlemek için
```

Örnek çıktıda 25 pencereden **7 tespit** çıkar, hepsi saldırgan `192.168.56.200`'den:

| Pencere | Kural | Risk | Düzey |
|---|---|---|---|
| 12:01:00 | port_scan | 0,99 | high |
| 12:01:30 → 12:02:20 | brute_force | 0,53 → 0,65 → 0,72 → 0,83 → 0,93 → 0,93 | low → … → high |

Normal istemci (`192.168.56.50`) hiç işaretlenmez; 12:00:30'daki uzun meşru SSH oturumu dahil.

**Backend tarafı:** Sensör aynı saldırgan için her pencerede yeni olay üretir. Bu yüzden
`propose_action` artık `block_ip` / `isolate_host` için hedefte **geçerli bir eylem** (bekleyen öneri,
süresi dolmamış önlem, TTL penceresindeki kuru çalıştırma) varsa yenisini açmaz, mevcut olanı döndürür ve
denetim kaydına `deduplicated` yazar. Örnek senaryoda 7 olay → panelde **tek** onay bekleyen engel.
İki olay aynı anda işlenirse (birden fazla worker) PostgreSQL danışma kilidi, aynı hedef için tek eylem açılmasını sağlar (`core.actions._lock_target`).

## Canlı izleme (`--follow`)

Toplu modda dosya bir kez okunur. `--follow` dosyayı `tail -f` gibi takip eder; her 10 saniyelik
pencere bittikten sonra değerlendirilir ve tespit varsa hemen backend'e gider. Panelde saldırı,
saldırı sürerken görünür.

```bash
python detect.py ../lab/data/conn.log --follow --send       # yalnızca YENİ kayıtları izler
python detect.py ../lab/data/conn.log --follow --send -v    # kural tetiklenmeyen pencereleri de yazar
python detect.py ../lab/data/conn.log --follow --from-start # dosyada zaten olanları da işler
```

Nasıl çalışır ve neye dikkat etmeli:

- **Gecikme:** Zeek bir bağlantıyı bitince yazar ve `ts` bağlantının BAŞLANGICIDIR; uzun bir bağlantı
  kendi penceresi geçtikten sonra gelir. Bu yüzden pencere bitiminden `--grace` sn (varsayılan 8) sonra
  kapanır. Tespit en geç yaklaşık `pencere + grace` = 18 sn sonra panelde olur.
- **Geç kalan kayıt:** Pencere kapandıktan sonra gelen kayıt atılır ve çıkışta sayılır
  (`N kayıt geç geldiği için atlandı`). Bu sayı sıfırdan belirgin büyükse `--grace` artırılmalı.
- **Aynı sonuç:** Canlı mod `Detector` sınıfını (kurallar + ısrar bonusu) toplu modla paylaşır. Örnek
  `sample/conn.log` canlı akıtıldığında toplu moddaki aynı 7 tespit çıkar (`test_follow.py`).
- **Saat farkı sorun değil:** Pencerenin bitip bitmediği, kayıtların kendi zamanı ile izleyicinin
  saati arasındaki farktan öğrenilir; Zeek konteyneri ve Windows saati farklı olsa da çalışır.
- **Backend kapalıysa:** İzleme durmaz; o olay atlanır ve "gönderilemedi" diye sayılır. Token
  reddedilirse (401) durur.
- **Zeek yeniden başlarsa:** Dosya kısalırsa (Zeek `conn.log`'u sıfırlar) baştan okunur.
- **Durdurma:** Ctrl+C; çıkışta özet yazılır, kapanmamış pencereler gönderilmez.

## Modeli ikinci sinyal olarak kullanmak (`--model`)

Eğitilmiş XGBoost modeli (`ml/`) kurallara EK olarak çalışabilir. Sensör xgboost kurmaz: model
`ml/export_model.py` ile küçük bir JSON'a çevrilir (`models/xgb.json`, 600 ağaç, ~200 KB), `tree_model.py`
ağaçları standart kütüphaneyle gezer (XGBoost'la aynı olasılıkları verdiği `ml/test_export_model.py` ile sınanır).

    python detect.py sample/conn.log --model models/xgb.json
    python detect.py lab/data/conn.log --follow --send --model models/xgb.json --model-threshold 0.9

Karar kuralları:

- **Kural tetiklendiyse karar kuralındır.** Skor değişmez; nedenlere "model de aynı fikirde" ya da
  "model farklı tür öneriyor" notu eklenir.
- **Kural susmuş, model bir saldırı sınıfını `--model-threshold` (varsayılan 0,90) üstünde olasılıkla
  görüyorsa** "yalnızca model" tespiti çıkar. Skoru 0,50 (eşikte) ile 0,80 (olasılık 1,0) arasındadır, ısrar
  bonusu dahil en çok 0,85: yani kural kanıtı olmadan **"high" çıkmaz**.
- Modelin **"brute_force"** demesi yalnızca giriş servisi portlarında (21, 22, 23, 3389, 5900) sinyal sayılır:
  model "çok bağlantı, tek port" örüntüsünü başka bir porta (örn. DNS 53) da brute force sanabiliyor. Bu gerekçe
  alan bilgisine dayanır (brute force bir kimlik doğrulama servisine yapılır), eşik taramasıyla bulunmadı.
- Model yoksa davranış öncekiyle birebir aynıdır.

Kararın kaynağı panele de gider: olay gövdesinde `features.detected_by` (`rules`, `rules+model`, `model`) ve modelin
kendi görüşü (`xgb_label`, `xgb_score`) bulunur. Panelde tablodaki risk rozetinin yanında "Yalnızca model" ya da
"Kural + model" rozeti, olay çekmecesinde "Modelin görüşü" satırı görünür. Sensör `--model` olmadan çalışıyorsa
rozet çıkmaz. Denemek için: `docker compose exec backend python manage.py emit_test_event --ip 203.0.113.7 --detected-by model`.

Neden kuralların yerine geçmiyor? Laboratuvarda brute force'u model yakalayamadı (0/4), ssh.log'lu kurallar 4/4
yakaladı. Model ise kuralların kaçırdığı bazı taramaları/brute force pencerelerini yakalıyor. CIC test
pencerelerinde (tek pencere, ısrar bonusu yok, `ssh.log` yok) ölçüm:

| Eşik | Tarama (30) | Brute force (281) | Normalde yanlış alarm (29.289) |
| --- | --- | --- | --- |
| yalnızca kurallar | 24 | 242 | 7 |
| + model, 0,99 | 27 | 274 | 9 |
| + model, 0,95 | 29 | 274 | 18 |
| + model, 0,90 (varsayılan) | 30 | 274 | 18 |
| + model, 0,50 | 30 | 274 | 25 |

Dikkat: tarama sınıfı test kümesinde yalnızca 30 pencere; sonuçlar kaba bir işarettir, kesin başarı değildir.
Modelin yeniden üretimi: `cd ml; python train_xgb.py data/windows_lycos.csv --save data/xgb.json; python export_model.py data/xgb.json ../sensor/models/xgb.json`.

## Autoencoder'ı üçüncü sinyal olarak kullanmak (`--autoencoder`)

Eğitilmiş Autoencoder (`ml/autoencoder.py`) kurallara ve modele EK üçüncü sinyal olarak çalışabilir. XGBoost'tan
farklı olarak ayrı bir dışa aktarma betiğine gerek yok (scikit-learn'ün `MLPRegressor`'ı zaten düz ağırlık/sapma
dizileri tutuyor), tek adımda sensörün okuyacağı küçük JSON'a yazılır (`models/autoencoder.json`, 3 KB):

    cd ml && python autoencoder.py data/windows_lycos.csv --save ../sensor/models/autoencoder.json

`autoencoder_model.py` ölçekleyiciyi ve ağın ileri geçişini (dot + sapma, gizli katmanlarda tanh, çıktıda yok)
standart kütüphaneyle çalıştırır, scikit-learn'le aynı yeniden kurma hatasını üretir (`ml/test_autoencoder.py::
ExportTests`: doğrulama pencerelerinde en çok 1e-6 fark).

    python detect.py sample/conn.log --autoencoder models/autoencoder.json
    python detect.py lab/data/conn.log --follow --send --model models/xgb.json --autoencoder models/autoencoder.json

Karar kuralları:

- **Kural ya da model zaten tetiklendiyse** yalnızca "otomatik kodlayıcı da bu pencereyi normalden farklı buldu"
  notu eklenir, skor değişmez.
- **Hepsi sessizse ve yeniden kurma hatası eğitim eşiğini aşıyorsa** "yalnızca anomali" tespiti çıkar.
  Autoencoder, modelin aksine belirli bir saldırı SINIFI iddia etmez (yalnızca "normalden farklı" der); bu
  yüzden `attack_type` sabit **"anomali"** ve tavanı (0,75) modelinkinden (0,85) de düşüktür.
- Eşik (varsayılan p99) eğitim sırasında modele gömülür: modelin olasılık eşiği gibi dağıtım-zamanı ayarlanan
  bir CLI bayrağı (`--model-threshold` benzeri) yoktur, çünkü bu zaten `--save` sırasında seçilen bir tohum ve
  yüzdelik dilim ile belirlenir.
- Autoencoder yoksa davranış öncekiyle birebir aynıdır.

Kararın kaynağı panele de gider: olay gövdesinde `features.detected_by` (artık `anomaly` değerini de alabilir)
ve autoencoder'ın kendi görüşü (`ae_score`, 0-1'e sıkıştırılmış "ne kadar anormal" ölçüsü - olasılık değildir)
bulunur. Panelde "Yalnızca anomali" rozeti, olay çekmecesinde "Otomatik kodlayıcı" satırı görünür. Denemek için:
`docker compose exec backend python manage.py emit_test_event --ip 203.0.113.7 --detected-by anomaly --ae-score 0.7`.

Neden kuralların ve modelin yerine geçmiyor? `ml/README.md`'deki ölçüme göre autoencoder, kuralların ve
XGBoost'un HİÇ yakalayamadığı DoS ailesini (ddos, dos_hulk, dos_goldeneye, dos_slowloris) yakalıyor, ama
brute force'ta kördür (bağlantı düzeyinde normal görünür, AE99 recall 0,00) - üçüncü sinyal rakip değil,
tamamlayıcı.

## LSTM'i dördüncü sinyal olarak kullanmak (`--lstm`)

Eğitilmiş LSTM (`ml/lstm.py`) kurallara, modele ve autoencoder'a EK dördüncü sinyal olarak çalışabilir.
XGBoost gibi ayrı bir dışa aktarma adımı var (ağın kendisi değil, dışa aktarım TEK pencereye değil bir
DİZİYE bakan bir model için ayrıca ölçekleyici/dizi-uzunluğu taşıması gerektiği için):

    cd ml && python lstm.py data/windows_lycos.csv --save ../sensor/models/lstm.json

`lstm_model.py` ağın ileri geçişini (unutma/girdi/çıktı/aday kapıları, standart LSTM hücresi) standart
kütüphaneyle çalıştırır, NumPy'deki `LSTM.forward` ile aynı olasılıkları üretir (`ml/test_lstm.py::
ExportTests`: gerçek bir dizide 1e-6 hassasiyetle birebir).

    python detect.py sample/conn.log --lstm models/lstm.json
    python detect.py lab/data/conn.log --follow --send --model models/xgb.json --autoencoder models/autoencoder.json --lstm models/lstm.json

Autoencoder/XGBoost'tan temel fark: LSTM TEK pencereye değil, AYNI KAYNAKTAN ardışık `seq_len` (varsayılan 5)
pencerelik bir DİZİYE bakar. Bu yüzden `Detector`, her kaynak IP için son `seq_len` pencereyi ayrıca biriktirir
(`lstm_buffers`, ısrar zincirinden - `streaks` - bağımsız bir durum). Pencereler arasında bir zaman boşluğu
varsa (bir sonraki pencere tam `WINDOW_SECONDS` sonra başlamıyorsa, `ml/lstm_sequences.py` ile aynı kural)
biriken dizi orada kesilir, yeniden birikmeye başlar. O kaynak için yeterli pencere birikene kadar LSTM'in
hiç görüşü yoktur - bu "LSTM sessiz kaldı" DEĞİLDİR, henüz karar veremiyor olmaktır.

Karar kuralları:

- **Kural, model ya da (dizi doluysa) LSTM'in kendisi zaten bir karar verdiyse** LSTM'in görüşü yalnızca not
  olarak eklenir ("LSTM de bu diziyi X olarak işaretledi"), skor değişmez.
- **Kural ve model sessizse, LSTM (dizi dolu) emin bir saldırı görüyorsa** "yalnızca LSTM" tespiti çıkar.
  Model gibi belirli bir saldırı SINIFI iddia eder (autoencoder'ın aksine), ama kendi test dizilerinde
  XGBoost'tan biraz daha düşük macro-F1 ve çok küçük port_scan desteğiyle (12 dizi) ölçüldüğü için tavanı
  (0,80) modelinkinden (0,85) düşük, autoencoder'ınkinden (0,75) yüksektir. Öncelik sırası: kurallar > model
  > LSTM > autoencoder.
- Model gibi, olmayan bir kimlik doğrulama portuna "brute_force" denmesi sinyal sayılmaz.
- LSTM yoksa davranış öncekiyle birebir aynıdır.

Kararın kaynağı panele de gider: `features.detected_by` artık `lstm` değerini de alabilir, ve LSTM'in kendi
görüşü (`lstm_score`, en olası sınıfının olasılığı) bulunur. Autoencoder'dan farklı olarak LSTM'in HANGİ
sınıfı önerdiği ayrı bir veritabanı alanında TUTULMAZ (`Event.lstm_score` tek başına var, `Event.lstm_label`
yok) - yalnızca sinyal sayıldığında metne yazılan nedenlerde görünür; sinyal sayılmadığında (örn. "normal"
dediğinde) yalnızca skor alanı dolar, metne bir şey eklenmez. Panelde "Yalnızca LSTM" rozeti, olay çekmecesinde
"LSTM" satırı görünür. Denemek için:
`docker compose exec backend python manage.py emit_test_event --ip 203.0.113.7 --detected-by lstm --lstm-score 0.91`.

Dürüst sınır: laboratuvar örneğinde (Kademe 4) LSTM, kuralların ve XGBoost'un (ssh.log ile) yakaladığı kaba
kuvvet dizisini YAKALAYAMADI - %99,9 olasılıkla "normal" dedi. Tek koşu, küçük örnek; ama CIC/LycoS ile kendi
lab'ımızdaki trafik arasındaki dağılım farkının üç modeli de (XGBoost, autoencoder, LSTM) aynı şekilde
etkilediğini gösteriyor - ayrıntı için `ml/README.md`.

Peki "yalnızca LSTM" gerçekten hiç mi tetiklenmiyor? `emit_test_event` yöntemi (yukarıda) yalnızca panelin
alanı doğru gösterdiğini kanıtlar, sensörün kendisinin gerçekten böyle bir karar verdiğini değil. Gerçek
veride (CIC/LycoS test bölmesi, 272 saldırı dizisi) aradık: XGBoost, tek bir pencerede bile hiç 0,90'ın
altına düşmüyor - yani "model kararsız ama LSTM diziden anlıyor" durumu bu veri setinde hiç OLUŞMUYOR; model
zaten her zaman en güçlü sinyal. Modelin karar sınırını (600 ağaçlık XGBoost'un tek bir pencereye "normal"
dediği ama LSTM'in aynı beş pencerelik diziye "port_scan" dediği bir nokta) elle arayıp bulduk ve
`sample/lstm_demo_conn.log` adıyla gerçekçi bir conn.log'a döktük: kaynak IP önce 4 pencere boyunca ılımlı,
giderek iki porta (4444, 8080) başarısız bağlanıyor (kurallar hiçbir pencerede tetiklenmiyor - 10 porttan,
8 bağlantıdan uzak), son pencerede üçü de başarısız oluyor. XGBoost bu son pencereye tek başına bakınca
"normal" diyor (0,874 olasılıkla); LSTM beş pencerenin TAMAMINA bakınca "port_scan" diyor (1,00 olasılıkla):

    python detect.py sample/lstm_demo_conn.log --model models/xgb.json --autoencoder models/autoencoder.json --lstm models/lstm.json --no-ssh

çıktı: `port_scan risk=0.75 medium  yalnızca LSTM: dizinin son penceresi port_scan olasılığı 1.00, kurallar ve
model tetiklenmedi`. `--send` eklersen backend'e gerçekten gider, panelde gerçek (elle oluşturulmuş test olayı
değil) bir "Yalnızca LSTM" tespiti olarak görünür. Dürüst olmak gerekirse bu da KURGULANMIŞ bir sınır durumu -
gerçek bir saldırganın davranışı değil, modelin matematiksel sınırını gösteren bir örnek - ama sensör KODUNUN
dördüncü sinyali gerçekten, uçtan uca, canlı olarak üretebildiğinin kanıtı.

## Dosyalar

- `zeek_reader.py`: Zeek TSV (varsayılan) ve JSON biçimini okuyan, bağımlılıksız okuyucu.
- `read_conn_log.py`: dosyayı özetleyen komut (Kademe 1).
- `features.py`: pencere başına 7 özelliği hesaplayan fonksiyonlar (Kademe 2).
- `extract_features.py`: özellik tablosunu gösteren / CSV'ye yazan komut (Kademe 2).
- `rules.py`: kurallar (port taraması, brute force: bağlantı ve parola kanıtı) + ısrar bonusu (Kademe 3).
- `client.py`: tespiti backend'in JSON biçimine çevirir ve `POST /api/events/` ile yollar (Kademe 3).
- `detect.py`: conn.log → özellik → kural → (isteğe bağlı) backend komutu (Kademe 3); `--follow` ile canlı.
- `tree_model.py`: XGBoost modelini XGBoost'suz çalıştıran ağaç yorumlayıcısı; `models/xgb.json`: dışa aktarılmış model.
- `autoencoder_model.py`: Autoencoder'ı scikit-learn'süz çalıştıran yorumlayıcı; `models/autoencoder.json`: dışa aktarılmış model.
- `lstm_model.py`: LSTM'i NumPy'siz çalıştıran, dizi-tabanlı yorumlayıcı; `models/lstm.json`: dışa aktarılmış model.
- `follow.py`: dosyayı takip eden `tail_records` ve pencereleri kapatan `LiveMonitor` (canlı izleme).
- `sample/conn.log`: sentetik örnek.
- `sample/lstm_demo_conn.log`: kuralların ve XGBoost'un sessiz kaldığı, yalnızca LSTM'in diziden yakaladığı
  sentetik örnek (bkz. LSTM bölümü).
- `test_zeek_reader.py`, `test_features.py`, `test_rules.py`, `test_client.py`, `test_follow.py`, `test_model.py`, `test_anomaly.py`, `test_lstm.py`: testler.
