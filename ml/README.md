# ML katmanı

Sensörün kurallarının yanına makine öğrenmesi modelleri (XGBoost, Autoencoder, LSTM) koyuyoruz.
Modeller **sensörle aynı 7 özelliği** (`sensor/features.py`) kullanır; böylece eğitimde öğrendiği
canlıda da geçerli olur.

| Kademe | Konu | Durum |
|---|---|---|
| ML-1 | LycoS-IDS2017 akışlarını (kaynak IP, 10 sn) pencerelerine çevirmek | **tamam** |
| ML-2 | Zamana göre eğitim/test bölmesi, kural tabanlı kıyas, metrikler | **tamam** |
| ML-3 | XGBoost | **tamam** |
| ML-4 | Lab pencerelerinde dış doğrulama | **tamam** |
| ML-5 | Autoencoder (anomali tespiti) | **tamam** |
| ML-6 | LSTM | **tamam** |
| ML-7 | Sensöre bağlamak (XGBoost + Autoencoder + LSTM) | **tamam** |

## ML-1: veri hazırlığı

CIC-IDS2017'nin `MachineLearningCVE` CSV'lerinde kaynak IP ve zaman yok; pencere kuramayız. Bu yüzden
IP ve mikrosaniye zaman damgası içeren **LycoS-IDS2017** (aynı trafiğin düzeltilmiş akış çıkarımı) kullanılır.

```
python lycos_windows.py <lycos-ids2017 klasörü> --out data/windows_lycos.csv
```

Klasörde `*-WorkingHours.pcap_lycos.csv` dosyaları aranır. Çıktı sütunları:
`day, src_ip, window_start, <7 özellik>, top_port, top_dst_host, label, label_share, n_flows`
(`top_port` ve `top_dst_host` model girdisi değil; kurallar `top_port`a bakar).

- Özellik hesabı burada yeniden yazılmadı: her akış Zeek `conn.log` kaydına benzeyen bir sözlüğe çevrilip
  sensörün `features.extract` fonksiyonundan geçer.
- `conn_state` LycoS'ta yok; bayraklardan yaklaşık üretilir (`state_from_flags`). Yalnızca `fail_ratio` için
  gereken "başarısız mı" ayrımı korunur.
- `label` pencerenin en çok görülen akış etiketidir, `label_share` payıdır. Karışık pencereler
  (`label_share < 1`) ML-2'de ayıklanır.
- Veri ve çıktı git'e girmez (`ml/data/`).

Testler (pandas gerekir, yoksa ilgili testler atlanır):

```
cd ml
python -m unittest
```

## ML-2: bölme, metrikler, kural kıyası

```
python dataset.py data/windows_lycos.csv      # bölme özeti
python baseline.py data/windows_lycos.csv     # sensörün kuralları aynı pencerelerde
```

- `dataset.py`: sınıflar normal / port_scan / brute_force (FTP+SSH-Patator birleşik). Bölme **zamana göre**:
  her saldırı etiketi kendi zaman çizgisinde (ilk %60 train, 60 sn gap, kalanı test); normal trafik gün gün.
  DoS, web saldırıları, bot ve karışık pencereler (`label_share < 1`) dışarıda kalır.
- `metrics.py`: karışıklık matrisi, precision / recall / F1, macro-F1, FPR; elle yazıldı, hepsi matristen türer.
- `baseline.py`: `sensor/rules.py` aynen çalıştırılır (tüm pencereler zamana göre beslenir, ısrar bonusu
  için). CIC'te ssh.log olmadığından `ssh_failed_auth = 0` verilir.

## ML-3: XGBoost

```
pip install -r requirements.txt
python train_xgb.py data/windows_lycos.csv --save data/xgb.json
```

Aynı bölme, aynı metrikler, kurallarla yan yana. Girdi yalnızca sensörün 7 özelliği (IP ve port model girdisi
değil). Sınıf dengesizliği için örnek ağırlığı (`balanced_weights`); hiperparametreler sabit ve ayarlanmadı,
çünkü test setine bakarak ayar yapmak testi "görülmemiş" olmaktan çıkarır.

## Panelde görmek: Model değerlendirmesi sekmesi

```
python export_report.py data/windows_lycos.csv --out ../backend/core/ml_report.json
```

Betik aynı bölmeyi, aynı modeli ve kuralları çalıştırıp sonuçları küçük bir JSON'a yazar
(`backend/core/ml_report.json`). Panelin "Model değerlendirmesi" sekmesi bu dosyayı yalnızca staff'a
`/panel/api/ml/` ile sunar. Sekme **çevrimdışı** sonucu gösterir; canlı kararlar hâlâ kurallardan gelir.
Veri veya model değişirse dosya yeniden üretilir.

## ML-4: Lab doğrulaması

```
python lab_eval.py ../lab/data/conn.log ../lab/data/runs.jsonl --train data/windows_lycos.csv
```

CIC'te eğitilen model (ML-3 ile aynı sabit parametreler) ve kurallar, kendi lab'ımızda gerçek nmap/Hydra ile
üretilen, hiç görülmemiş trafiğe verilir. Etiketin kaynağı koşu günlüğüdür. Kurallar hem ssh.log ile hem
onsuz ölçülür; model ile adil kıyas "ssh.log yok" olandır. Lab örneği küçüktür, sonuç işaret olarak okunmalıdır.

### Lab sonucu (2026-11-21, tek temiz koşu)

Koşular: 2 normal (2 dk), 1 nmap taraması (1-100 port, `-T2`), 1 Hydra SSH (4 iş parçacığı); koşular
birbirine karışmadan arka arkaya, 33 tam pencere ölçüldü (yarım pencereler ve koşu dışı 2 pencere hariç).

| | normal (22) | port tarama (7) | kaba kuvvet (4) |
|---|---|---|---|
| XGBoost | 22/22 | 7/7 | 0/4 |
| Kurallar (ssh.log ile) | 22/22 | 7/7 | 4/4 |
| Kurallar (ssh.log olmadan) | 22/22 | 7/7 | 0/4 |

Yanlış alarm yok. Port tarama CIC'ten kendi lab'ımıza aktarıldı. Kaba kuvvet aktarılmadı ve nedeni veride
görülüyor: Hydra bir SSH bağlantısında birkaç parola dener, `conn.log`'ta pencere başına 1-4 uzun bağlantı
kalır (normal bir SSH oturumundan ayırt edilemez). Asıl kanıt `ssh.log`'taki başarısız deneme sayısıdır;
modelin girdisinde bu yoktur ve CIC'te ssh.log da yoktur. Örnek çok küçüktür (4 kaba kuvvet penceresi),
sonuç bir işarettir. Ham lab dosyaları `.gitignore`'dadır; çalıştırmak için `lab/README.md`.

## ML-5: Autoencoder

```
python autoencoder.py data/windows_lycos.csv
```

Yalnızca normal pencerelerle eğitilen küçük bir sinir ağı (7 → 5 → 3 → 5 → 7, scikit-learn `MLPRegressor`).
Girdiyi tekrar kurmaya çalışır; normali iyi kurar, öğrenmediği trafiği kuramaz ve hatası büyür. Hata
eşiğin üstündeyse alarm. Eşik, eğitim normallerinin zamanca son %20'sindeki hatanın yüzdeliğidir (%99 ve %99,9),
test setine bakılarak seçilmez. Sinir ağı başlangıca duyarlı olduğundan 5 tohumla çalışır; AUC için ortalama ve
en kötü/en iyi değer verilir. Mimari sonuçlara bakılmadan sabitlendi; iki ek mimari yalnızca duyarlılık
denemesi olarak bakıldı ve sonuçlar mimariye duyarlıdır (özellikle DoS türlerinde), bu yüzden tek sayıya
güvenilmez.

Karşılaştırma, aynı pencerelerde (test normal 29 289, yanlış alarm oranı: kurallar %0,02, XGBoost %0,12,
autoencoder p99 %0,98, p99,9 %0,11). Alarm verilen pencere oranı:

| tür | n | kurallar | XGBoost | yalnızca n_conns eşiği (p99) | AE p99 | AE p99,9 |
|---|---|---|---|---|---|---|
| ddos | 119 | 0,00 | 0,00 | 0,98 | 1,00 | 0,66 |
| dos_hulk | 84 | 0,00 | 0,00 | 0,86 | 0,90 | 0,81 |
| dos_goldeneye | 35 | 0,00 | 0,00 | 0,06 | 0,87 | 0,10 |
| dos_slowloris | 136 | 0,00 | 0,01 | 0,00 | 0,69 | 0,38 |
| portscan (test) | 30 | 0,80 | 1,00 | 0,80 | 0,83 | 0,80 |
| ssh_patator (test) | 140 | 0,74 | 0,96 | 0,00 | 0,00 | 0,00 |
| ftp_patator (test) | 141 | 0,99 | 0,99 | 0,00 | 0,00 | 0,00 |
| web saldırıları, bot, slowhttptest | 12-330 | ~0 | ~0 | ~0 | ~0 | ~0 |

Okuma: kurallar ve XGBoost tarama ve kaba kuvvette güçlü, DoS ailesini hiç yakalamıyor; autoencoder DoS
ailesini yakalıyor, ama kaba kuvveti göremiyor (bağlantı düzeyinde normal görünür). Yani üç yöntem birbirini
tamamlıyor. Dürüst notlar: (1) en basit rakip olan "bağlantı sayısı eşiği" DDoS ve Hulk'ta autoencoder kadar
iyidir; autoencoder'ın asıl katkısı çok özelliği birlikte görmesiyle GoldenEye ve Slowloris'te ortaya çıkar.
(2) %1 yanlış alarm bütçesi canlıda çok alarm demektir; %0,1'e inince DoS yakalama oranı düşer. (3) Web
saldırıları, bot ve slowhttptest bu 7 bağlantı özelliğiyle normalden ayrılamıyor (bot pencereleri normalden bile
"daha normal"); yük (HTTP içeriği) görünmeden bu mümkün değil. (4) Heartbleed ve SQL injection 12 pencere,
sonuçları işaret.

### Eğitimi görmek: `ae_plots.py`

```
pip install matplotlib
python ae_plots.py data/windows_lycos.csv [--out figures]
```

`autoencoder.py` ile aynı ağı (aynı mimari, tohum 0, aynı veri bölmesi) bu sefer `verbose` açık eğitir: her
epoch'un kaybı terminale yazılır. Eşiği aynı yoldan (doğrulama normallerinin p99'u) bulur ve
`sensor/models/autoencoder.json`'daki kayıtlı eşikle karşılaştırır; aynıysa grafiklerdeki model canlıda çalışan
modeldir. Hiçbir model dosyasının üstüne yazmaz, yalnızca iki grafik üretir:

- `ae_loss.png`: epoch'a göre eğitim kaybı (öğrenme eğrisi).
- `ae_errors.png`: test normal pencereleri ve saldırı gruplarının (DoS ailesi, port tarama, Patator, web/bot)
  yeniden kurma hatası dağılımı, eşik çizgisiyle. Autoencoder saldırıyı değil normalden sapmayı ölçer:
  normalden belirgin ayrılan türler eşiğin sağına düşer, normale benzeyenler (Patator, web, bot) solunda kalır.

## ML-6: LSTM

### Veri hazırlığı

```
python lstm_sequences.py data/windows_lycos.csv [--seq-len 5]
```

XGBoost ve autoencoder tek pencereye bakıyor; LSTM ardışık pencerelerin DİZİSİNE bakıyor. `lstm_sequences.py`
pencereleri `dataset.py`'nin aynı ML-2 bölmesiyle (train/gap/test) alıp kaynak IP'ye göre gruplar, zaman
sırasına dizer ve `--seq-len` uzunluğunda kayan pencereyle diziler üretir. Dizinin etiketi son penceresinin
sınıfıdır. İki kural veri sızıntısını önler: bir dizi asla iki bölmeyi (train/test) karıştırmaz, ve pencereler
arasında trafiksiz bir zaman boşluğu varsa (bir sonraki pencere tam 10 sn sonra başlamıyorsa) dizi orada
kesilir, yeni bir dizi başlar.

### Eğitim ve sonuç

```
python lstm.py data/windows_lycos.csv [--seq-len 5] [--hidden 8] [--epochs 60]
```

Model, yalnızca NumPy ile sıfırdan yazıldı (bu projenin diğer tüm "öğrenen" parçaları gibi): standart LSTM
hücresi + dizinin SON adımının gizli durumundan (h_T) tek doğrusal katmanla 3 sınıfa. Eğitim elle türetilmiş
BPTT (zaman içinde geri yayılım) ve Adam optimizer ile. `test_lstm.py`'de sayısal (sonlu-fark) gradyan kontrolü
var: elle türetilen geri yayılımın doğru türev hesapladığını küçük rastgele bir ağda ispatlar. Sınıf
dengesizliği XGBoost'taki gibi `balanced_weights` ile düzeltilir; ağırlıklar rastgele başlatıldığı için 3
tohumla eğitilip ortalama/en kötü/en iyi macro-F1 raporlanır (autoencoder.py'deki gibi).

Test sonucu (tohum 0/1/2, dizi uzunluğu 5, 14.218 eğitim / 8.103 test dizisi):

| | precision | recall | f1 | destek |
|---|---|---|---|---|
| normal | 0,999 | 0,999 | 0,999 | 7.831 |
| port_scan | 0,632 | 1,000 | 0,774 | 12 |
| brute_force | 0,996 | 0,973 | 0,984 | 260 |

macro-F1 ortalama 0,863 (en kötü 0,833, en iyi 0,919), accuracy 0,998, FPR 0,0010 (en iyi tohum). port_scan'in
f1'i düşük görünüyor ama destek (12 dizi) çok küçük; tek yanlış pencere skoru büyük oynatıyor — aynı uyarı
ML-9'daki geniş güven aralıklarında da var.

Dürüst sınır: bu metrikler yalnızca LSTM'in KENDİ test dizileri üzerinde (dizi-sonu pencereler, 8.103 örnek).
Kurallar ve XGBoost tüm test pencerelerinde çalışıyor (29.600 pencere) ve aynı alt kümeye göre filtrelenmedi;
yani burada üçünü doğrudan yan yana koyan TEK bir tablo yok. Kabaca aynı büyüklükte bir macro-F1 (XGBoost
0,896'ya karşı LSTM ortalama 0,863) elde edildiğini söylemek doğru, ama "LSTM XGBoost'tan iyi/kötü" demek için
aynı örneklerde ayrı bir kıyas gerekir — bu, `lstm_sequences.py`'nin dizi-sonu pencerelerin kaynak satırlarını
da döndürmesini gerektirir ve olası bir sonraki adım olarak bırakıldı.

## ML-7: Modeli sensöre bağlamak

Eğitilmiş XGBoost, canlı sensörde kurallara ek ikinci sinyal olarak çalışabilir (`sensor/detect.py --model`).
Sensör xgboost kurmadığı için model önce küçük bir JSON'a çevrilir:

    python export_model.py data/xgb.json ../sensor/models/xgb.json

`sensor/tree_model.py` bu JSON'daki ağaçları standart kütüphaneyle gezip XGBoost'la aynı olasılıkları üretir
(`test_export_model.py`: toy veride en çok 1e-5 fark; gerçek modelde 3000 pencerede en çok 2e-7). Karar kuralları
ve ölçüm tablosu için `sensor/README.md`. Kısaca: kural tetiklenirse karar kuralındır, kural susup model >= 0,90
emin ise skoru en çok 0,85 olan "yalnızca model" tespiti çıkar. Tek pencerede kural + model, taramada 24 → 30 / 30,
brute force'ta 242 → 274 / 281 yakalar; normalde yanlış alarm 7 → 18 (29.289 pencere; modelin brute_force'u yalnızca giriş portlarında sayılır).

Autoencoder (ML-5) da üçüncü bir sinyal olarak aynı şekilde bağlandı (`sensor/detect.py --autoencoder`), çünkü
kuralların ve XGBoost'un HİÇ yakalayamadığı DoS ailesini (ddos, dos_hulk, dos_goldeneye, dos_slowloris) yakalayan
tek katman oydu. XGBoost'tan farklı olarak ayrı bir "dışa aktar" betiğine gerek yok (`MLPRegressor.coefs_`/
`intercepts_` zaten düz sayı dizileri), tek adımda yazılır:

    python autoencoder.py data/windows_lycos.csv --save ../sensor/models/autoencoder.json

`sensor/autoencoder_model.py` bu JSON'daki ölçekleyici (ortalama/sapma) ve ağırlıkları standart kütüphaneyle
çalıştırıp scikit-learn'ün `MLPRegressor.predict`'iyle aynı yeniden kurma hatasını üretir (`test_export_model.py`
ile aynı fikirdeki `ml/test_autoencoder.py::ExportTests`: doğrulama pencerelerinde en çok 1e-6 fark). Eşik
(varsayılan p99) eğitim sırasında modele gömülür, modelin olasılık eşiği gibi dağıtım-zamanı bir CLI bayrağı
yoktur. Karar kuralları: kural ya da model zaten tetiklendiyse yalnızca "otomatik kodlayıcı da anormal buldu"
notu eklenir; ikisi de sessizse ve hata eğitim eşiğini aşıyorsa skoru en çok 0,75 olan "yalnızca anomali"
tespiti çıkar (belirli bir saldırı sınıfı iddia etmez, bu yüzden tavanı modelinkinden de düşük). Ayrıntı ve
rozetler için `sensor/README.md`.

LSTM (ML-6) da dördüncü bir sinyal olarak bağlandı (`sensor/detect.py --lstm`), ama XGBoost/autoencoder'dan
farklı bir zorluğu var: TEK pencereye değil, aynı kaynaktan ardışık `seq_len` (varsayılan 5) pencerelik bir
DİZİYE bakıyor. Dışa aktarım XGBoost'taki gibi ayrı bir adım:

    python lstm.py data/windows_lycos.csv --save ../sensor/models/lstm.json

`sensor/lstm_model.py` bu JSON'daki ağırlıkları (unutma/girdi/çıktı/aday kapıları) standart kütüphaneyle
gezip NumPy'deki `LSTM.forward` ile aynı olasılıkları üretir (`ml/test_lstm.py::ExportTests`: gerçek bir
dizide 1e-6 hassasiyetle birebir). Sensör tarafında `Detector`, her kaynak IP için son `seq_len` pencereyi
ayrıca biriktirir (`Detector.lstm_buffers`); pencereler arasında bir zaman boşluğu varsa (lstm_sequences.py
ile aynı kural) dizi orada kesilir, o kaynak için yeterli pencere birikene kadar LSTM'in hiç görüşü yoktur.
Öncelik sırası: kurallar > model > LSTM > autoencoder (belirli bir sınıf iddia ettiği için autoencoder'ın
üstünde, ama kendi test dizilerinde XGBoost'tan biraz daha düşük macro-F1 ve çok küçük port_scan desteği
(12 dizi) taşıdığı için modelin altında; skoru en çok 0,80). Karar kuralları ve rozetler için `sensor/README.md`.

Dürüst sınır: laboratuvar örneğinde (ML-4) LSTM, kuralların ve XGBoost'un (ssh.log ile) yakaladığı kaba
kuvvet dizisini YAKALAYAMADI - olasılığı %99,9 "normal" dedi. Tek bir koşu, küçük örnek, kesin yargı için
yetersiz, ama CIC/LycoS dağılımıyla kendi lab'ımızdaki trafik arasındaki farkın (ML-4'teki ssh.log/conn.log
ayrımıyla aynı aile) LSTM'i de etkilediğini gösteriyor - bu üç modelin ortak zaafı, sürpriz değil.

## ML-8: Etiket gürültüsü deneyi (172.16.0.1)

CIC-IDS2017'de bütün saldırılar tek adresten gelir (172.16.0.1, güvenlik duvarının NAT adresi). Aynı adresten
"benign" etiketli 103 pencere de var. XGBoost'un yanlış alarmlarının çoğu bu adresten çıktığı için sorduk:
bunlar gerçekten model hatası mı, yoksa etiket hatası mı?

    python label_noise.py data/windows_lycos.csv

Bu pencerelerin profili normal pencerelerden belirgin biçimde farklı: bağlantıların **hepsi başarısız** olanlar %64
(diğer normallerde %5,2); hepsi başarısız ve **hiç bayt akmayanlar** %21 (diğerlerinde %0,18); %58'i aynı adresin
bir saldırı penceresine 5 dakikadan yakın. Yani tarama/saldırı kuyruğuna benziyorlar.

| Yöntem | Değerlendirme | Yanlış alarm | FPR % | Tarama P | Tarama R | macro-F1 |
| --- | --- | --- | --- | --- | --- | --- |
| kurallar | tüm test (29.289 normal) | 7 | 0,024 | 0,80 | 0,80 | 0,908 |
| kurallar | şüpheliler hariç (29.205) | 0 | 0,000 | 1,00 | 0,80 | 0,938 |
| XGBoost | tüm test | 31 | 0,106 | 0,58 | 0,97 | 0,897 |
| XGBoost | şüpheliler hariç | 12 | 0,041 | 0,88 | 0,97 | 0,964 |
| XGBoost (şüpheliler eğitimden de çıkarıldı) | tüm test | 35 | 0,119 | 0,57 | 0,97 | 0,893 |
| XGBoost (şüpheliler eğitimden de çıkarıldı) | şüpheliler hariç | 16 | 0,055 | 0,85 | 0,97 | 0,957 |

(XGBoost satırları İkra'nın makinesindeki çıktıdan; kurallar her ortamda aynı.)

Okuma:
- Şüpheli pencereler değerlendirmeden çıkınca modelin yanlış alarmı 31 → 12'ye, kuralların 7 → 0'a düşüyor.
  Yani yanlış alarmın yarısından fazlası (kurallarda hepsi) bu adresten. Bu bulgu iki ortamda da (bizim
  sandbox'ta 35 → 16) ve 10 farklı rastgele tohumda (14-18 aralığı) tekrarlandı: sağlam.
- Şüphelileri EĞİTİMDEN de çıkarmanın etkisi sağlam DEĞİL. Sandbox'ta (xgboost 3.4.1) 10 tohumun hepsinde
  yanlış alarm azaldı (35 → 30), ama İkra'nın makinesinde arttı (31 → 35). Aynı veri ve aynı sabit
  parametreler, farklı sonuç: XGBoost sürümü/platformu farkı. Bu yüzden "eğitimdeki etiket gürültüsü modeli
  bozuyor" demek için henüz kanıt yok. Not: model sonuçları sürüme göre birkaç yanlış alarm oynayabilir;
  sensöre giren model `sensor/models/xgb.json` dosyasıdır (yeniden eğitim aynı ağaçları vermeyebilir).
- Hiçbir şey kanıtlanmadı: pcap olmadan bu pencerelerin saldırı olduğunu söyleyemeyiz, sadece etiketin
  güvenilmez olduğuna dair güçlü bir işaret var. Pencereler yeniden etiketlenmedi.
- Kalan 12-16 yanlış alarm başka kaynaklardan (örneğin DNS sunucusu 192.168.10.3'ün 53. porta 12 bağlantısı
  "brute_force" görülmüş): bunlar gerçek model hatası.
- Tarama sınıfı testte yalnızca 30 pencere; precision/recall oynak, kesin sonuç değil.

## ML-9: H1, eşit yanlış alarm oranında karşılaştırma

Bugüne dek kıyas "her yöntem kendi eşiğinde" yapıldı: kuralların yanlış alarmı %0,02, modelinki %0,1. Fazla alarm veren
yöntem doğal olarak daha çok saldırı yakalar, bu adil değil. `equal_fpr.py` yanlış alarm oranını sabitler ve o
orandaki yakalama oranına (recall, Wilson %95 güven aralığıyla) bakar:

    python equal_fpr.py data/windows_lycos.csv

Her sınıf için pencereye skor: model = sınıfın olasılığı; kurallar = o sınıfta tetiklenen kuralın risk skoru (ısrar
bonusu dahil, tetiklenmediyse 0). CIC'de ssh.log yok, kuralların parola kanıtı kullanılamıyor.

Sandbox çıktısı (xgboost 3.4.1; senin makinende birkaç pencere oynayabilir). Recall [güven aralığı]:

| Sınıf | Normalde izin verilen yanlış alarm | Kurallar | XGBoost |
| --- | --- | --- | --- |
| port_scan (30 pencere) | %0,02 | 0,80 [0,63-0,90] | 0,33 [0,19-0,51] |
| port_scan | %0,05 | 0,80 | 0,97 [0,83-0,99] |
| port_scan | %0,10 ve üstü | 0,80 | 1,00 [0,89-1,00] |
| brute_force (281 pencere) | %0,02 | 0,86 [0,82-0,90] | 0,97 [0,94-0,99] |
| brute_force | %0,10 | 0,86 | 0,97 |
| brute_force | %1 | 0,86 | 0,98 [0,96-0,99] |

Okuma (dürüst sınırlarla):
- **brute_force:** model aynı ya da daha az yanlış alarmda belirgin biçimde daha çok yakalıyor, güven aralıkları
  ayrık. Ama CIC'de kurallar ssh.log'suz; labda tablo ters (model 0/4, ssh.log'lu kurallar 4/4), yani bu üstünlük
  veri setine özgü olabilir.
- **port_scan:** çok sıkı bütçede (%0,02) kurallar iyi, model kötü; %0,05 ve üstünde model önde, ama 30 pencerede
  güven aralıkları çakışıyor: "model daha iyi" diyemeyiz, "kuralların kaçırdığı bir kısmı modelin bulduğu" doğru.
- Kural eğrisi seyrek (skorlar birkaç değer alıyor): kurallar bütçe artınca recall kazanamaz (0,80'de takılır).
  Eşiklerini (SCAN_MIN_PORTS vb.) değiştirmek ayrı bir deney; burada kurallar sabit.
- Aynı analiz 172.16.0.1'in "benign" pencereleri dışarıda tekrarlandığında model her bütçede port_scan'de 1,00'a
  çıkıyor (kural 0,80). Bu pencerelerin etiketi şüpheli (ML-8), bu yüzden bu satırı ana sonuç yapmadık.
- Sonuç: H1 ("model, kurallardan eşit yanlış alarmda daha iyi") brute_force için CIC'de destekleniyor, port_scan için
  belirsiz, labda desteklenmiyor. Kısacası "iki yöntem birbirini tamamlıyor" bulgusu duruyor.

## ML-12: H1 ve etiket gürültüsünü panele taşımak

ML-8 ve ML-9'un sayıları artık "Model değerlendirmesi" sekmesinde de var: iki H1 tablosu (normallerin hepsiyle ve
172.16.0.1'in şüpheli pencereleri hariç) ve etiket gürültüsü tablosu. Bölümler raporda yoksa panel gizler.

Mevcut `ml_report.json`'un geri kalanına (XGBoost, kurallar, autoencoder, lab) dokunmadan yalnızca bu bölümleri
üretmek / yenilemek için:

    python export_report.py data/windows_lycos.csv --out ../backend/core/ml_report.json --extras-only

Sayılar kullanılan xgboost sürümüne bağlıdır (kendi makinen ile başka bir ortam küçük farklar verebilir), bu
yüzden rapora `xgboost_version` da yazılır ve panel notunda görünür. README'deki ML-8 ve ML-9 tabloları senin
makinendeki sayılardır; raporu aynı makinede üretirsen panelle README tutarlı olur.

## ML-13: Panel geri bildirimiyle yeniden eğitim (eski vs yeni model)

ML-4 (lab doğrulaması), modelin KONTROLLÜ lab saldırılarına (koşu günlüğü etiketiyle) nasıl genellediğini
ÖLÇER, hiçbir şeyi yeniden eğitmez. Bu deney farklı bir soru sorar: panelin GERÇEK operasyonel insan
kararları (Onayla / Yanlış alarm, `backend/core/management/commands/export_ml_features.py` ile dışa
aktarılır) eğitime KATILIRSA, orijinal CIC/LycoS test setindeki performans bozulur mu, ve model bu
gerçek lab trafiğine (hiç görmediği) ne kadar genelliyor?

```
python retrain_with_feedback.py data/windows_lycos.csv ml_veri.csv
python retrain_with_feedback.py data/windows_lycos.csv ml_veri.csv --save data/xgb_v2.json --chart figures
```

`ml_veri.csv`, panelde `export_ml_features --out ml_veri.csv` ile üretilen dosyadır (bkz. ana `README.md`,
Adım 17). Etiket eşlemesi: panel `attack` dediyse olayın kendi `attack_type`'ı (CLASSES'ta değilse —
ör. `sql_injection`, bu projenin 3 sınıfı dışında — atlanır), `false_positive` dediyse `normal` (insan
"bu saldırı değilmiş" demiştir). Üç sayı üretir, hepsi AYNI orijinal test bölmesinde/metriklerle:

1. **Eski model** (yalnızca orijinal train) → orijinal test — ML-3'ün kendi benchmark'ı, tekrar hesaplanır.
2. **Eski model** → panel geri bildirimi (eski model bunu hiç görmedi) — gerçek genelleme ölçer, muhtemelen
   raporun en değerli sayısı.
3. **Yeni model** (orijinal train + geri bildirim) → orijinal test — geri bildirim eklemek benchmark'ta
   gerilemeye mi sebep oldu, kontrolü.

Yeni modelin KENDİ eğitiminde kullandığı geri bildirim verisinde ayrıca ölçülmesi BİLEREK yapılmaz: bu
modeli kendi ezberiyle sınamak olur, iyimser/yanıltıcı bir sayı üretir. `--chart`, orijinal test setinde
sınıf başına F1'i eski/yeni model için yan yana çizer (yalnızca metin tablosunun özeti, raporun asıl kanıtı
tablolardır).

**Dürüst sınır:** laboratuvardaki gerçek onay/yanlış-alarm sayısı küçükse (bir bitirme projesi lab'ında
muhtemel) sonuçlar bir İŞARETTİR, istatistiksel olarak güçlü bir kanıt değildir — ML-4'ün kendi uyarısıyla
aynı mantık. Script örnek sayısı sıfır veya çok azsa çökmez/uydurmaz: feedback verisi yoksa yeniden eğitim
ve `--chart` atlanır, yalnızca eski modelin kendi benchmark'ı yazdırılır ve bu açıkça belirtilir.

Artık panelde de görünüyor (bkz. ML-14).

## ML-14: ML-13'ü panele taşımak

ML-12'nin ML-8/ML-9'u taşıdığı gibi, ML-13'ün üç sayısı da artık "Model değerlendirmesi" sekmesinde: kaç
geri bildirim kullanılabildi, eski/yeni modelin orijinal testteki makro-F1'i, eski modelin geri bildirimdeki
makro-F1'i (ML-13'ün en değerli sayısı) ve iki karışıklık matrisi (eski model → geri bildirim, yeni model →
orijinal test). Bölüm raporda yoksa (ya da içinde henüz kullanılabilir geri bildirim yoksa ikinci matris ve
"yeni model" KPI'ları) panel gizler — ML-12'deki aynı "isteğe bağlı bölüm" deseni.

ML-8/ML-9'dan FARKI: o ikisi tek bir sabit CSV'den (`data/windows_lycos.csv`) üretilir, her çalıştırmada aynı
sonucu verir. Bu bölüm panelin CANLI, sürekli değişen insan kararlarına bağlı — bu yüzden `--lab` gibi isteğe
bağlı bir argüman (`--feedback`) olarak eklendi, otomatik her seferinde üretilmez:

    python export_report.py data/windows_lycos.csv --out ../backend/core/ml_report.json \
        --extras-only --feedback ml_veri.csv

`ml_veri.csv`, panelde `export_ml_features --out ml_veri.csv` ile üretilen AYNI dosyadır (ML-13, Adım 17).
`--extras-only` autoencoder gibi yavaş kısımlara dokunmadan yalnızca bu bölümü (ve H1/etiket gürültüsünü)
yeniler; `--feedback` olmadan çalıştırılırsa rapordaki mevcut `retrain_feedback` bölümüne dokunulmaz (silinmez,
sadece güncellenmez). Panel kararları değiştikçe (yeni onay/yanlış-alarm) bu komutu tekrar çalıştırıp
`ml_report.json`'u commit etmek gerekir — ML-12/ML-13'teki gibi panel dosyayı olduğu gibi okur, kendi hesabını
yapmaz.
