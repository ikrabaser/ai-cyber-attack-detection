"""Açıklanabilir Yapay Zekâ (XAI) modülleri için model yükleme/çıkarım katmanı.

Neden sensor/*_model.py'yi DOĞRUDAN import ETMİYORUZ: sensör, bilinçli olarak bağımlılıksız ve
Django'dan tamamen ayrı, kendi başına deploy edilen bir bileşen (bkz. sensor/tree_model.py modül
docstring'i) — `from features import FEATURES` gibi paket-olmayan, "sensor/ klasörü sys.path'te"
varsayımıyla yazılmış içe aktarmalar kullanıyor, ayrıca backend container'ı docker-compose.yml'da
yalnızca `backend/` klasörünü görüyor (`build: ./backend`, `volumes: - ./backend:/app`) — sensor/
klasörüne hiç erişimi yok. Bu yüzden üç model yorumlayıcısının ÇIKARIM mantığını (ağırlık/ağaç
gezme, aynı matematik) burada BİREBİR yeniden yazıyoruz; model dosyalarının (xgb.json,
autoencoder.json, lstm.json) bir kopyasını da backend/core/ml_models/ altına koyduk.

ÖNEMLİ — senkron sorumluluğu: Model yeniden eğitilip `ml/export_model.py` / `ml/autoencoder.py
--save` / `ml/lstm.py --save` ile yeniden dışa aktarıldığında, YENİ JSON dosyalarının hem
sensor/models/ hem de backend/core/ml_models/ altına kopyalanması gerekir — ikisi senkron değilse
açıklamalar (SHAP/hata ayrıştırması/pencere duyarlılığı) sensörün o an CANLI kullandığı modelden
FARKLI bir modeli açıklamış olur. Bu modül kasıtlı olarak sensörünkiyle birebir aynı matematiği
uygular (yorumlar da sensor/*_model.py'den aktarılmıştır) — ikisi arasında davranış farkı
oluşursa bu bir hatadır, SENSÖRÜN mantığı burada yeniden türetilmemiştir.
"""

import json
import math
import os

# sensor/features.py::FEATURES ile BİREBİR aynı olmalı (isim ve SIRA). Sensör dizisi tek kaynak;
# burada elle kopyalanmıştır çünkü backend container'ı sensor/ klasörünü göremez (yukarı bkz.).
FEATURES = [
    "n_conns", "n_dst_ports", "n_dst_hosts", "fail_ratio", "mean_duration", "mean_bytes",
    "top_port_share",
]

_MODELS_DIR = os.path.join(os.path.dirname(__file__), "ml_models")


def _f32(x):
    import struct
    return struct.unpack("f", struct.pack("f", x))[0]


class TreeModel:
    """XGBoost ağaç topluluğunu bağımlılıksız gezen yorumlayıcı — sensor/tree_model.py ile birebir
    aynı mantık (bkz. o dosyanın docstring'i: float32 yuvarlama, "x < eşik" bölme kuralı, NaN için
    kaydedilen varsayılan dal)."""

    def __init__(self, classes, features, base_margin, trees, tree_class):
        if list(features) != list(FEATURES):
            raise ValueError(f"model özellik sırası uyuşmuyor: {list(features)} != {list(FEATURES)}")
        self.classes = list(classes)
        self.features = list(features)
        self.base_margin = list(base_margin)
        self.trees = [
            (t["f"], [_f32(v) for v in t["t"]], t["l"], t["r"], t["d"]) for t in trees
        ]
        self.tree_class = list(tree_class)

    @classmethod
    def load(cls, path):
        with open(path, encoding="utf-8") as fh:
            d = json.load(fh)
        return cls(d["classes"], d["features"], d["base_margin"], d["trees"], d["tree_class"])

    def _leaf(self, tree, x):
        feat, thr, left, right, dleft = tree
        node = 0
        while left[node] != -1:
            v = x[feat[node]]
            if v != v:  # NaN: eksik değer, kaydedilen varsayılan yöne
                node = left[node] if dleft[node] else right[node]
            else:
                node = left[node] if v < thr[node] else right[node]
        return thr[node]

    def margins(self, row):
        """Ham puanlar (softmax'tan önce), sınıf sırasına göre. `row`'daki bir özellik float('nan')
        ise (SHAP hesaplamasında "bu özellik bilinmiyor" anlamında kullanılır), ağacın kendi
        eğitimde öğrendiği varsayılan dal izlenir — bkz. modül docstring'i, `_leaf`."""
        x = [
            float("nan") if row[name] is None or (isinstance(row[name], float) and row[name] != row[name])
            else _f32(float(row[name]))
            for name in self.features
        ]
        m = list(self.base_margin)
        for tree, c in zip(self.trees, self.tree_class):
            m[c] += self._leaf(tree, x)
        return m

    def predict_proba(self, row):
        m = self.margins(row)
        top = max(m)
        e = [math.exp(v - top) for v in m]
        s = sum(e)
        return {c: v / s for c, v in zip(self.classes, e)}


class AutoencoderModel:
    """sensor/autoencoder_model.py ile birebir aynı mantık (7->5->3->5->7 MLP, tanh gizli
    katmanlarda, çıkış katmanında identity; log1p + (x-ortalama)/sapma ölçekleme)."""

    def __init__(self, features, log_features, mean, std, weights, biases, threshold, quantile=None, seed=None):
        if list(features) != list(FEATURES):
            raise ValueError(f"model özellik sırası uyuşmuyor: {list(features)} != {list(FEATURES)}")
        self.features = list(features)
        self.log_features = set(log_features)
        self.mean = [float(v) for v in mean]
        self.std = [float(v) for v in std]
        self.weights = [[[float(v) for v in row] for row in w] for w in weights]
        self.biases = [[float(v) for v in b] for b in biases]
        self.threshold = float(threshold)
        self.quantile = quantile
        self.seed = seed

    @classmethod
    def load(cls, path):
        with open(path, encoding="utf-8") as fh:
            d = json.load(fh)
        return cls(d["features"], d["log_features"], d["mean"], d["std"], d["weights"], d["biases"],
                   d["threshold"], d.get("quantile"), d.get("seed"))

    def scaled(self, row):
        """Dışa açık: açıklama modülü hem ölçeklenmiş x'i hem de yeniden kurulan y'yi ayrı ayrı
        görmek zorunda (özellik bazlı hata ayrıştırması için) — bkz. core/explain.py."""
        x = []
        for i, name in enumerate(self.features):
            v = float(row[name])
            if name in self.log_features:
                v = math.log1p(v)
            x.append((v - self.mean[i]) / self.std[i])
        return x

    def forward(self, x):
        a = x
        last = len(self.weights) - 1
        for i, (w, b) in enumerate(zip(self.weights, self.biases)):
            z = [sum(a[j] * w[j][k] for j in range(len(a))) + b[k] for k in range(len(b))]
            a = z if i == last else [math.tanh(v) for v in z]
        return a

    def error(self, row):
        x = self.scaled(row)
        y = self.forward(x)
        return sum((xi - yi) ** 2 for xi, yi in zip(x, y)) / len(x)

    def is_anomaly(self, row):
        return self.error(row) > self.threshold


def _sigmoid(z):
    return 1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, z))))


class LstmModel:
    """sensor/lstm_model.py ile birebir aynı mantık (elle LSTM ileri geçişi, `classes` sırasına
    göre bir pencere DİZİSİ için olasılık)."""

    def __init__(self, features, log_features, mean, std, classes, hidden, seq_len,
                 weights, bias, out_weights, out_bias, seed=None):
        if list(features) != list(FEATURES):
            raise ValueError(f"model özellik sırası uyuşmuyor: {list(features)} != {list(FEATURES)}")
        self.features = list(features)
        self.log_features = set(log_features)
        self.mean = [float(v) for v in mean]
        self.std = [float(v) for v in std]
        self.classes = list(classes)
        self.hidden = int(hidden)
        self.seq_len = int(seq_len)
        self.W = [[float(v) for v in row] for row in weights]
        self.b = [float(v) for v in bias]
        self.Wy = [[float(v) for v in row] for row in out_weights]
        self.by = [float(v) for v in out_bias]
        self.seed = seed

    @classmethod
    def load(cls, path):
        with open(path, encoding="utf-8") as fh:
            d = json.load(fh)
        return cls(d["features"], d["log_features"], d["mean"], d["std"], d["classes"], d["hidden"],
                    d["seq_len"], d["weights"], d["bias"], d["out_weights"], d["out_bias"], d.get("seed"))

    def _scaled(self, row):
        x = []
        for i, name in enumerate(self.features):
            v = float(row[name])
            if name in self.log_features:
                v = math.log1p(v)
            x.append((v - self.mean[i]) / self.std[i])
        return x

    def predict_proba(self, rows):
        if len(rows) != self.seq_len:
            raise ValueError(f"dizi uzunluğu {self.seq_len} olmalı, {len(rows)} geldi")
        H = self.hidden
        h = [0.0] * H
        c = [0.0] * H
        for row in rows:
            x = self._scaled(row)
            concat = h + x
            z = [sum(concat[j] * self.W[k][j] for j in range(len(concat))) + self.b[k] for k in range(4 * H)]
            f = [_sigmoid(v) for v in z[0:H]]
            i_gate = [_sigmoid(v) for v in z[H:2 * H]]
            o = [_sigmoid(v) for v in z[2 * H:3 * H]]
            g = [math.tanh(v) for v in z[3 * H:4 * H]]
            c = [f[k] * c[k] + i_gate[k] * g[k] for k in range(H)]
            h = [o[k] * math.tanh(c[k]) for k in range(H)]
        logits = [sum(h[j] * self.Wy[k][j] for j in range(H)) + self.by[k] for k in range(len(self.classes))]
        top = max(logits)
        exps = [math.exp(v - top) for v in logits]
        total = sum(exps)
        return dict(zip(self.classes, (v / total for v in exps)))


# Modeller küçük ama xgb.json 600 ağaç içeriyor (bkz. ml/train_xgb.py PARAMS) — her istek için
# yeniden ayrıştırmamak için süreç içinde bir kez yükleyip önbelleğe alıyoruz. Dosyalar deploy
# zamanında sabit (yalnızca elle yeniden eğitilip kopyalanınca değişir), bu yüzden bir request
# ortasında değişmesi beklenmez.
_cache = {}


def _cached(name, path, loader):
    if name not in _cache:
        if not os.path.exists(path):
            _cache[name] = None
        else:
            _cache[name] = loader(path)
    return _cache[name]


def load_xgb():
    return _cached("xgb", os.path.join(_MODELS_DIR, "xgb.json"), TreeModel.load)


def load_autoencoder():
    return _cached("autoencoder", os.path.join(_MODELS_DIR, "autoencoder.json"), AutoencoderModel.load)


def load_lstm():
    return _cached("lstm", os.path.join(_MODELS_DIR, "lstm.json"), LstmModel.load)
