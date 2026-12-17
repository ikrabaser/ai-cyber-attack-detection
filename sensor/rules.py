"""Kural tabanlı risk skoru (Kademe 3). Henüz model yok: kurallar elle yazılmış ve okunabilir.

Neden önce kurallar? (1) Modellerin ölçülebilir bir kıyas noktası olur: "model, basit kurallardan
daha iyi mi?". (2) Sensör -> backend -> panel hattını modelden bağımsız olarak uçtan uca
kurmuş oluruz. (3) Bir saldırının veride neye benzediğini kendi gözümüzle yazmak, sonra
modelin neyi öğrendiğini anlamamızı kolaylaştırır.

Her kural bir özellik satırına (Kademe 2) bakar, tetiklenirse (skor, nedenler) döner:

  port_scan    : bir pencerede çok sayıda FARKLI porta dokunmak.
                 skor = 0,55 + 0,25 x port bolluğu + 0,20 x başarısız oran
  brute_force  : iki kanıttan biri (ikisi de varsa yüksek skorlu olan):
                 (a) bir giriş servisine (SSH, RDP...) kısa sürede çok sayıda BAĞLANTI.
                     skor = 0,50 + 0,20 x bağlantı bolluğu
                 (b) Zeek ssh.log'a göre çok sayıda BAŞARISIZ PAROLA DENEMESİ. Hydra gibi araçlar bir
                     bağlantıdan birkaç deneme yapar; (a) bunu göremez, (b) doğrudan sayar.
                     skor = 0,60 + 0,20 x deneme bolluğu (doğrudan kanıt: taban daha yüksek)

Tek pencere kanıtı zayıf olabilir (brute force'un ilk penceresi ~0,53). Ama saldırı sürdükçe
şüphe artmalı: aynı kaynakta aynı kural tekrar tekrar tetikleniyorsa her tekrar skora +0,10
ekler (en fazla +0,40). Buna "ısrar (persistence)" bonusu diyoruz. Tekrarlar peş peşe olmak
zorunda değil: araya o kaynaktan HİÇ kayıt gelmeyen pencereler girebilir (en çok 9 pencere = 90 sn),
çünkü Hydra gibi araçlar bağlantıyı uzun açık tutar ve Zeek bağlantıyı BAŞLADIĞI pencereye yazar:
200 sn'lik bir saldırı 40-60 sn arayla 5 ayrı patlama gibi görünür. Araya o kaynaktan kuralı
tetiklemeyen bir kayıt girerse (kaynak o pencerede başka türlü davrandı) zincir yine kopar.

İsteğe bağlı ikinci sinyal: eğitilmiş XGBoost modeli (`tree_model.py`, `Detector(model=...)`). Kurallara
EK olarak çalışır, onların yerini almaz: (1) kural tetiklendiyse karar kuralındır (model yalnızca "aynı
fikirde" ya da "başka tür öneriyor" notu ekler); (2) kural tetiklenmedi ama model bir saldırı sınıfını
yeterince emin (varsayılan olasılık >= 0,90) görüyorsa "yalnızca model" tespiti üretilir. Böyle tespitin
skoru en çok MODEL_ONLY_MAX (0,85) olur: kural kanıtı olmadan "high" çıkmaz. Neden böyle? Laboratuvarda
brute force'u modelin hiç yakalayamadığı (0/4), kuralların ssh.log ile 4/4 yakaladığı görüldü; port taramasında
ise ikisi de iyi. Model olmadan davranış tamamen aynı kalır.

İsteğe bağlı ÜÇÜNCÜ sinyal: eğitilmiş Autoencoder (`autoencoder_model.py`, `Detector(autoencoder=...)`).
Model gibi EK çalışır, kural ya da model zaten tetiklendiyse yalnızca "otomatik kodlayıcı da anormal buldu"
notu eklenir, skor değişmez. İkisi de sessizse ve yeniden kurma hatası eğitim eşiğini aşıyorsa "yalnızca
anomali" tespiti üretilir. Autoencoder, modelin aksine belirli bir saldırı SINIFI iddia etmez (yalnızca
"normalden farklı" der); bu yüzden attack_type sabit "anomali" ve tavanı (ANOMALY_ONLY_MAX=0,75) modelinkinden
(0,85) de düşüktür: daha az kanıtla üretiliyor. Neden böyle? ml/README.md'deki ölçüme göre autoencoder
kuralların ve XGBoost'un HİÇ yakalayamadığı DoS ailesini (ddos, dos_hulk, dos_goldeneye, dos_slowloris)
yakalıyor, ama brute force'ta kördür (bağlantı düzeyinde normal görünür) - yani üçüncü sinyal rakip değil,
tamamlayıcı.

`ae_score`, model olasılığı GİBİ DEĞİLDİR (0,5-1 arası bir olasılık değil): hatanın eşiğe oranının 0-1'e
sıkıştırılmış hâlidir (eşikte tam 0,5, eşiğin 2 katında ve üstünde 1,0). 0,5 sınırı "sinyal" sayılıp
sayılmayacağına karar verir - modeldeki MODEL_MIN_PROB'un karşılığı, ama CLI'dan ayarlanamaz: autoencoder'ın
eşiği (p99/p99,9 seçimi) eğitim sırasında `ml/autoencoder.py --save` ile modele gömülür, modelin olasılık
eşiği gibi dağıtım-zamanı bir ayar değildir.

İsteğe bağlı DÖRDÜNCÜ sinyal: eğitilmiş LSTM (`lstm_model.py`, `Detector(lstm=...)`). Model (XGBoost) gibi
BELİRLİ bir saldırı sınıfı iddia eder (autoencoder gibi değil), ama TEK pencereye değil, aynı kaynaktan
ardışık `seq_len` (varsayılan 5) pencerelik bir DİZİYE bakar - bu yüzden öncelik sırasında modelin ALTINA,
autoencoder'ın ÜSTÜNE konur: belirli bir sınıf iddia ettiği için "yalnızca anomali"den daha güçlü kanıt
sayılır, ama ml/README.md'deki ölçüme göre kendi test dizilerinde XGBoost'tan biraz daha düşük macro-F1
(0,863 ortalama, XGBoost 0,896) ve port_scan için çok küçük destek (12 dizi) taşıdığı için modelden daha
zayıf kabul edilir. Sıra: kurallar > model > LSTM > autoencoder. Her kaynak IP için son `seq_len` pencere
ayrıca biriktirilir (`Detector.lstm_buffers`); pencereler arası bir zaman boşluğu varsa (ml/lstm_sequences.py
ile aynı kural) dizi orada kesilir, yeniden birikmeye başlar - o kaynak için yeterli pencere birikene kadar
LSTM'in hiç görüşü yoktur (sessiz kalmak değil, henüz karar veremiyor olmak).

Dürüst sınır: `lstm_score` (XGBoost'un xgb_label/xgb_score ikilisinden farklı olarak) yalnızca bir SAYI;
LSTM'in hangi sınıfı önerdiği ayrı bir veritabanı alanında tutulmaz (`Event.lstm_score` tek başına var,
`Event.lstm_label` yok), yalnızca metne yazılan nedenlerde (reasons) görünür - LSTM sinyal sayılmadığında
(örn. "normal" dediğinde) bu metin de eklenmez, yalnızca skor alanı dolar.

Kurallar bilerek SÜREYE (mean_duration) bakmaz: Kademe 2'de gördük, tek bir uzun meşru bağlantı
ortalamayı şişirip yanlış alarm üretiyordu.
"""

from dataclasses import dataclass, field

from features import WINDOW_SECONDS

# Kimlik doğrulama isteyen servisler: brute force bunlara karşı yapılır.
AUTH_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 3389: "RDP", 5900: "VNC"}

SCAN_MIN_PORTS = 10          # bir pencerede bu kadar farklı port: tarama şüphesi
SCAN_FULL_AT_EXTRA = 30      # 10 + 30 = 40 port ve üstünde "port bolluğu" tam sayılır

BRUTE_MIN_CONNS = 8          # penceredeki en az bağlantı sayısı
BRUTE_MIN_PORT_SHARE = 0.9   # bağlantıların en az %90'ı aynı giriş servisine
BRUTE_FULL_AT_EXTRA = 12     # 8 + 12 = 20 bağlantı ve üstünde "bolluk" tam sayılır

SSH_MIN_FAILED = 10          # bir pencerede en az bu kadar başarısız SSH parola denemesi
SSH_FULL_AT_EXTRA = 20       # 10 + 20 = 30 deneme ve üstünde "bolluk" tam sayılır

STREAK_MAX_GAP_WINDOWS = 9   # iki tetiklenme arası en çok bu kadar pencere (varsayılan 10 sn: 90 sn) geçebilir

STREAK_BONUS = 0.10
STREAK_BONUS_MAX = 0.40

MODEL_MIN_PROB = 0.90        # model bir saldırı sınıfını en az bu olasılıkla görürse "model sinyali" sayılır
MODEL_BASE_SCORE = 0.50      # eşikte (p = MODEL_MIN_PROB) yalnızca-model skoru
MODEL_SCORE_SPAN = 0.30      # p = 1,0'da skor 0,50 + 0,30 = 0,80
MODEL_ONLY_MAX = 0.85        # kural kanıtı yoksa (ısrar bonusu dahil) skor bunu geçemez -> "high" olmaz

LSTM_MIN_PROB = 0.90         # model eşiğiyle (MODEL_MIN_PROB) aynı anlam: LSTM bir sınıfı en az bu olasılıkla görsün
LSTM_BASE_SCORE = 0.50       # eşikte (p = LSTM_MIN_PROB) yalnızca-LSTM skoru
LSTM_SCORE_SPAN = 0.25       # p = 1,0'da skor 0,50 + 0,25 = 0,75 (modelin 0,30'undan az: daha küçük destekle ölçüldü)
LSTM_ONLY_MAX = 0.80         # kural kanıtı yoksa (ısrar bonusu dahil) skor bunu geçemez - modelin 0,85'inden düşük,
                             # autoencoder'ın 0,75'inden yüksek: belirli sınıf iddia eder ama daha az kanıtla ölçülmüştür

ANOMALY_FULL_AT_RATIO = 2.0              # hata eşiğin 2 katına ulaşınca ae_score tavana (1,0) çıkar
ANOMALY_MIN_SCORE = 1.0 / ANOMALY_FULL_AT_RATIO  # hata tam eşikteyse ae_score = 0,5: "sinyal" sayılma sınırı
ANOMALY_BASE_SCORE = 0.45                # sınırda (ae_score = 0,5) yalnızca-anomali skoru
ANOMALY_SCORE_SPAN = 0.30                # ae_score = 1,0'da skor 0,45 + 0,30 = 0,75
ANOMALY_ONLY_MAX = 0.75                  # kural/model kanıtı yoksa (ısrar bonusu dahil) skor bunu geçemez

# Backend'in risk düzeyi eşikleriyle aynı olmalı (backend/config/settings.py).
MEDIUM_AT, HIGH_AT = 0.7, 0.9


def level_for(score):
    # Backend skoru 4 hanede yuvarlanmış alır (client.build_event); aynı yuvarlama, yoksa 0,7 + 0,2 gibi
    # kayan nokta toplamları (0,8999999...) eşiğin hemen altında kalıp sensörde "medium", backend'de "high" olurdu.
    score = round(score, 4)
    return "high" if score >= HIGH_AT else "medium" if score >= MEDIUM_AT else "low"


@dataclass
class Detection:
    src_ip: str
    window_start: int
    attack_type: str
    risk_score: float
    reasons: list = field(default_factory=list)
    row: dict = field(default_factory=dict)
    # Model kullanıldıysa: modelin o pencereye verdiği sınıf/olasılık ve kararın kaynağı
    # ("rules" | "rules+model" | "model" | "anomaly"). Model yoksa model_label/model_score None kalır.
    model_label: str = None
    model_score: float = None
    # Autoencoder kullanıldıysa: 0-1'e sıkıştırılmış "ne kadar anormal" ölçüsü (bkz. modül docstring'i).
    anomaly_score: float = None
    # LSTM kullanıldıysa: en olası sınıfının olasılığı (hangi sınıf olduğu yalnızca reasons'ta; bkz. docstring).
    lstm_score: float = None
    # LSTM bir görüş verdiyse (lstm_score None değilse): o tahmine giden TAM pencere dizisi (eskiden
    # yeniye, `lstm.seq_len` uzunlukta ham satır sözlükleri). Açıklanabilir Yapay Zekâ (backend
    # core/explain.py::lstm_window_sensitivity) için — backend LSTM'i yeniden çalıştırıp "hangi
    # pencere ne kadar etkiliydi" diye sorabilsin diye. LSTM yoksa/dizi henüz olgunlaşmadıysa None.
    lstm_sequence: list = None
    detected_by: str = "rules"

    @property
    def level(self):
        return level_for(self.risk_score)


def port_scan(row):
    """Tetiklenirse (temel skor, nedenler), aksi halde None."""
    ports = row["n_dst_ports"]
    if ports < SCAN_MIN_PORTS:
        return None
    abundance = min(1.0, (ports - SCAN_MIN_PORTS) / SCAN_FULL_AT_EXTRA)
    score = 0.55 + 0.25 * abundance + 0.20 * row["fail_ratio"]
    return score, [
        f"{row['n_conns']} bağlantıyla {ports} farklı porta dokundu",
        f"bağlantıların %{row['fail_ratio'] * 100:.0f}'i başarısız",
    ]


def _brute_by_connections(row):
    port = row["top_port"]
    if (port not in AUTH_PORTS
            or row["top_port_share"] < BRUTE_MIN_PORT_SHARE
            or row["n_conns"] < BRUTE_MIN_CONNS):
        return None
    abundance = min(1.0, (row["n_conns"] - BRUTE_MIN_CONNS) / BRUTE_FULL_AT_EXTRA)
    return 0.50 + 0.20 * abundance, [
        f"{AUTH_PORTS[port]} ({port}) servisine {row['n_conns']} bağlantı "
        f"(bağlantıların %{row['top_port_share'] * 100:.0f}'i aynı porta)",
    ]


def _brute_by_failed_auth(row):
    failed = row.get("ssh_failed_auth", 0)
    if failed < SSH_MIN_FAILED:
        return None
    abundance = min(1.0, (failed - SSH_MIN_FAILED) / SSH_FULL_AT_EXTRA)
    return 0.60 + 0.20 * abundance, [
        f"{failed} başarısız SSH parola denemesi (Zeek ssh.log), {row['n_conns']} bağlantıda",
    ]


def brute_force(row):
    hits = [h for h in (_brute_by_connections(row), _brute_by_failed_auth(row)) if h]
    return max(hits, key=lambda h: h[0]) if hits else None


RULES = {"port_scan": port_scan, "brute_force": brute_force}


class Detector:
    """Özellik satırlarını TEK TEK alıp ısrar (persistence) zincirini kendisi tutan dedektör.

    `detect` dosyanın tamamını tarar; canlı izleme ise pencereler kapandıkça satır verir. İkisi de
    aynı sınıfı kullanır, bu yüzden aynı trafikte aynı skoru üretir. Satırlar zamana göre
    sıralı verilmelidir.
    """

    def __init__(self, window=WINDOW_SECONDS, model=None, model_threshold=MODEL_MIN_PROB, autoencoder=None,
                 lstm=None, lstm_threshold=LSTM_MIN_PROB):
        if not 0.0 < model_threshold < 1.0:
            raise ValueError("model_threshold 0 ile 1 arasında olmalı")
        if not 0.0 < lstm_threshold < 1.0:
            raise ValueError("lstm_threshold 0 ile 1 arasında olmalı")
        self.window = window
        self.model = model  # `tree_model.TreeModel` ya da None (yalnızca kurallar)
        self.model_threshold = model_threshold
        self.autoencoder = autoencoder  # `autoencoder_model.AutoencoderModel` ya da None
        self.lstm = lstm  # `lstm_model.LstmModel` ya da None
        self.lstm_threshold = lstm_threshold
        self.streaks = {}  # (kaynak, kural | "model" | "anomaly" | "lstm") -> (son tetiklenen pencere başlangıcı, sayı)
        self.lstm_buffers = {}  # kaynak IP -> son (en çok lstm.seq_len) pencere (dizi biriktirme, ısrar zincirinden ayrı)

    def _streak(self, key, window_start):
        """Israr zincirini bir adım ilerletir; (tetiklenme sayısı, bonus) döner."""
        prev = self.streaks.get(key)
        gap = window_start - prev[0] if prev is not None else None
        continues = gap is not None and 0 < gap <= STREAK_MAX_GAP_WINDOWS * self.window
        count = prev[1] + 1 if continues else 1
        self.streaks[key] = (window_start, count)
        return count, min(STREAK_BONUS_MAX, STREAK_BONUS * (count - 1))

    def _rules(self, row):
        best = None
        for name, rule in RULES.items():
            key = (row["src_ip"], name)
            hit = rule(row)
            if hit is None:
                self.streaks.pop(key, None)  # kural sustu: ısrar zinciri bozuldu
                continue

            base, reasons = hit
            count, bonus = self._streak(key, row["window_start"])
            score = min(1.0, base + bonus)
            if count > 1:
                reasons = [*reasons, f"{count}. tetiklenen pencere (+{bonus:.2f})"]
            if best is None or score > best.risk_score:
                best = Detection(row["src_ip"], row["window_start"], name, score, reasons, row)
        return best

    def _is_signal(self, row, cls, p):
        """Modelin görüşü "saldırı sinyali" sayılır mı? Sayılmazsa model ısrar zinciri de bozulur."""
        # Brute force = bir KİMLİK DOĞRULAMA servisine (SSH, FTP, RDP...) yüklenmek. Model "çok bağlantı, tek port"
        # örüntüsünü başka bir porta (örn. DNS 53) da brute force sanabiliyor; orada sinyal sayılmaz.
        not_auth_brute = cls == "brute_force" and row["top_port"] not in AUTH_PORTS
        if cls == "normal" or p < self.model_threshold or not_auth_brute:
            self.streaks.pop((row["src_ip"], "model"), None)
            return False
        return True

    def _model_opinion(self, row):
        """Model varsa (sınıf, olasılık, sinyal mi) üçlüsü, yoksa None."""
        if self.model is None:
            return None
        proba = self.model.predict_proba(row)
        cls = max(proba, key=proba.get)
        p = proba[cls]
        return cls, p, self._is_signal(row, cls, p)

    def _is_lstm_signal(self, row, cls, p):
        """LSTM'in görüşü "saldırı sinyali" sayılır mı? _is_signal (model) ile aynı istisna: olmayan bir
        kimlik doğrulama portuna 'brute_force' denmesi güvenilmez kabul edilir."""
        not_auth_brute = cls == "brute_force" and row["top_port"] not in AUTH_PORTS
        if cls == "normal" or p < self.lstm_threshold or not_auth_brute:
            self.streaks.pop((row["src_ip"], "lstm"), None)
            return False
        return True

    def _lstm_opinion(self, row):
        """LSTM varsa ve bu kaynak için yeterli ardışık pencere birikmişse (sınıf, olasılık, sinyal mi)
        üçlüsü, aksi halde None. Pencereler arası bir zaman boşluğu varsa (ml/lstm_sequences.py ile aynı
        kural) biriken dizi burada kesilir; dizi eksikken dönen None "LSTM sessiz kaldı" DEĞİLDİR, henüz
        yeterli geçmiş yok demektir (ısrar zincirine dokunulmaz)."""
        if self.lstm is None:
            return None
        ip = row["src_ip"]
        buf = self.lstm_buffers.get(ip, [])
        if buf and row["window_start"] != buf[-1]["window_start"] + self.window:
            buf = []  # boşluk: dizi burada kesilir, yeniden birikmeye başlar
        buf = (buf + [row])[-self.lstm.seq_len:]
        self.lstm_buffers[ip] = buf
        if len(buf) < self.lstm.seq_len:
            return None
        proba = self.lstm.predict_proba(buf)
        cls = max(proba, key=proba.get)
        p = proba[cls]
        return cls, p, self._is_lstm_signal(row, cls, p)

    def _ae_score(self, err):
        """Hatayı 0-1'e sıkıştırır (bkz. modül docstring'i): eşikte 0,5, 2 katında ve üstünde 1,0."""
        return min(1.0, (err / self.autoencoder.threshold) / ANOMALY_FULL_AT_RATIO)

    def _anomaly_opinion(self, row):
        """Autoencoder varsa (hata, eşiği aştı mı) ikilisi, yoksa None. Aşmadıysa ısrar zinciri bozulur."""
        if self.autoencoder is None:
            return None
        err = self.autoencoder.error(row)
        anomalous = err > self.autoencoder.threshold
        if not anomalous:
            self.streaks.pop((row["src_ip"], "anomaly"), None)
        return err, anomalous

    def feed(self, row):
        """Bir satır -> o (kaynak, pencere) için en yüksek skorlu tespit, yoksa None.

        Dört sinyal sırayla denenir (her biri yoksa adım atlanır): kural tetiklendiyse karar kuralındır
        (nota modelin, LSTM'in ve autoencoder'ın görüşü eklenir, skor değişmez); tetiklenmediyse ve model
        emin bir saldırı görüyorsa "yalnızca model" tespiti üretilir (skoru MODEL_ONLY_MAX ile sınırlı);
        o da sessizse ve LSTM (yeterli dizi birikmişse) emin bir saldırı görüyorsa "yalnızca LSTM"
        tespiti üretilir (skoru LSTM_ONLY_MAX ile sınırlı); o da sessizse ve autoencoder'ın yeniden kurma
        hatası eşiği aşıyorsa "yalnızca anomali" tespiti üretilir (skoru ANOMALY_ONLY_MAX ile sınırlı).
        Hiçbiri yoksa None.
        """
        best = self._rules(row)
        model_opinion = self._model_opinion(row)
        lstm_opinion = self._lstm_opinion(row)
        anomaly_opinion = self._anomaly_opinion(row)
        signal = model_opinion is not None and model_opinion[2]
        lstm_signal = lstm_opinion is not None and lstm_opinion[2]
        count, bonus = self._streak((row["src_ip"], "model"), row["window_start"]) if signal else (0, 0.0)
        l_count, l_bonus = self._streak((row["src_ip"], "lstm"), row["window_start"]) if lstm_signal else (0, 0.0)

        def note_lstm(det):
            if lstm_opinion is None:
                return
            cls, p, is_signal = lstm_opinion
            det.lstm_score = p
            # self.lstm_buffers[ip], _lstm_opinion içinde TAM BU tahmine giden dizi olarak
            # güncellendi (bkz. _lstm_opinion) — burada kopyasını alıyoruz (çağıran taraf sonradan
            # buf'u değiştirirse det bundan etkilenmesin diye).
            det.lstm_sequence = list(self.lstm_buffers[row["src_ip"]])
            if is_signal:
                det.reasons.append(f"LSTM de bu diziyi {cls} olarak işaretledi (olasılık {p:.2f})")

        def note_anomaly(det):
            if anomaly_opinion is None:
                return
            err, anomalous = anomaly_opinion
            det.anomaly_score = self._ae_score(err)
            if anomalous:
                ratio = err / self.autoencoder.threshold
                det.reasons.append(f"otomatik kodlayıcı da bu pencereyi normalden farklı buldu "
                                   f"(hata eşiğin {ratio:.1f} katı)")

        if best is not None:
            if model_opinion is not None:
                cls, p, _ = model_opinion
                best.model_label, best.model_score = cls, p
                if signal:
                    agrees = best.attack_type == cls
                    best.reasons.append(f"model de aynı fikirde ({cls}, olasılık {p:.2f})" if agrees
                                        else f"model farklı tür öneriyor: {cls} (olasılık {p:.2f})")
                    if agrees:
                        best.detected_by = "rules+model"
            note_lstm(best)
            note_anomaly(best)
            return best

        if signal:
            cls, p, _ = model_opinion
            base = MODEL_BASE_SCORE + MODEL_SCORE_SPAN * (p - self.model_threshold) / (1.0 - self.model_threshold)
            score = min(MODEL_ONLY_MAX, base + bonus)
            reasons = [f"yalnızca model: {cls} olasılığı {p:.2f}, kurallar tetiklenmedi"]
            if count > 1:
                reasons.append(f"model {count}. pencerede ısrar ediyor (+{bonus:.2f})")
            det = Detection(row["src_ip"], row["window_start"], cls, score, reasons, row,
                            model_label=cls, model_score=p, detected_by="model")
            note_lstm(det)
            note_anomaly(det)
            return det

        if lstm_signal:
            cls, p, _ = lstm_opinion
            base = LSTM_BASE_SCORE + LSTM_SCORE_SPAN * (p - self.lstm_threshold) / (1.0 - self.lstm_threshold)
            score = min(LSTM_ONLY_MAX, base + l_bonus)
            also = " ve model" if model_opinion is not None else ""
            reasons = [f"yalnızca LSTM: dizinin son penceresi {cls} olasılığı {p:.2f}, kurallar{also} tetiklenmedi"]
            if l_count > 1:
                reasons.append(f"LSTM {l_count}. pencerede ısrar ediyor (+{l_bonus:.2f})")
            det = Detection(row["src_ip"], row["window_start"], cls, score, reasons, row,
                            lstm_score=p, detected_by="lstm")
            # Bu dalda lstm_score zaten yukarıda doğrudan set edildiği için note_lstm() çağrılmıyor
            # (tekrar aynı işi yapardı) — ama lstm_sequence'ı note_lstm'in kendisiyle AYNI şekilde
            # yine de eklememiz gerekiyor (bkz. note_lstm ve modül docstring'i).
            det.lstm_sequence = list(self.lstm_buffers[row["src_ip"]])
            if model_opinion is not None:
                det.model_label, det.model_score = model_opinion[0], model_opinion[1]
            note_anomaly(det)
            return det

        if anomaly_opinion is not None and anomaly_opinion[1]:
            err, _ = anomaly_opinion
            ae_score = self._ae_score(err)
            a_count, a_bonus = self._streak((row["src_ip"], "anomaly"), row["window_start"])
            excess = min(1.0, (ae_score - ANOMALY_MIN_SCORE) / (1.0 - ANOMALY_MIN_SCORE))
            base = ANOMALY_BASE_SCORE + ANOMALY_SCORE_SPAN * excess
            score = min(ANOMALY_ONLY_MAX, base + a_bonus)
            ratio = err / self.autoencoder.threshold
            also = " ve model" if model_opinion is not None else ""
            reasons = [f"yalnızca otomatik kodlayıcı: yeniden kurma hatası eşiğin {ratio:.1f} katı, "
                      f"kurallar{also} tetiklenmedi"]
            if a_count > 1:
                reasons.append(f"anomali {a_count}. pencerede ısrar ediyor (+{a_bonus:.2f})")
            det = Detection(row["src_ip"], row["window_start"], "anomali", score, reasons, row,
                            anomaly_score=ae_score, detected_by="anomaly")
            if model_opinion is not None:
                det.model_label, det.model_score = model_opinion[0], model_opinion[1]
            note_lstm(det)
            return det

        return None


def detect(rows, window=WINDOW_SECONDS, model=None, model_threshold=MODEL_MIN_PROB, autoencoder=None,
           lstm=None, lstm_threshold=LSTM_MIN_PROB):
    """Özellik satırlarını (zamana göre sıralı) tarar, tetiklenen kurallar için Detection döndürür.

    Her (kaynak, pencere) için en fazla bir sonuç: tetiklenen kuralların en yüksek skorlusu.
    """
    detector = Detector(window, model, model_threshold, autoencoder, lstm, lstm_threshold)
    found = []
    for row in rows:
        det = detector.feed(row)
        if det is not None:
            found.append(det)
    return found
