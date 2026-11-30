"""Eğitilmiş LSTM'i bağımlılıksız çalıştırır (ML-7 devamı: dördüncü sinyal).

`tree_model.py` (XGBoost) ve `autoencoder_model.py` gibi: sensör NumPy/scikit-learn kurmaz, model
dosyasındaki ağırlıkları saf Python'la gezer. Fark şu: LSTM TEK pencereye değil, aynı kaynaktan
ardışık `seq_len` pencerelik bir DİZİYE bakar (bkz. `ml/lstm_sequences.py`, `ml/lstm.py`). Bu yüzden
burada tek bir `predict_proba(row)` değil, `predict_proba(rows)` var: çağıran taraf (sensor/rules.py)
dizinin birikmesinden ve pencereler arasında boşluk varsa dizinin kesilmesinden sorumludur.

Model dosyası `ml/lstm.py --save` ile üretilir (biçim: aşağıdaki `load`). Ağırlıkların anlamı
`ml/lstm.py::LSTM.forward`'daki ile birebir aynı: `W` satır sırası [unutma; girdi; çıktı; aday]
kapıları (her biri `hidden` satır), `concat = [h_önceki, x_t]` sırasıyla çarpılır.
"""

import json
import math

from features import FEATURES


def _sigmoid(z):
    return 1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, z))))


class LstmModel:
    """`classes` sırasına göre, bir pencere DİZİSİ için olasılık veren bağımlılıksız LSTM."""

    def __init__(self, features, log_features, mean, std, classes, hidden, seq_len,
                 weights, bias, out_weights, out_bias, seed=None):
        if list(features) != list(FEATURES):
            raise ValueError(
                f"model özellik sırası sensörünkiyle uyuşmuyor: {list(features)} != {list(FEATURES)}"
            )
        if len(mean) != len(features) or len(std) != len(features):
            raise ValueError("ortalama/sapma uzunluğu özellik sayısıyla uyuşmuyor")
        hidden = int(hidden)
        if len(weights) != 4 * hidden or any(len(row) != hidden + len(features) for row in weights):
            raise ValueError("ağırlık matrisi (4 x gizli boyut, gizli boyut + özellik sayısı) şeklinde olmalı")
        if len(bias) != 4 * hidden:
            raise ValueError("sapma vektörü uzunluğu 4 x gizli boyut olmalı")
        if len(out_weights) != len(classes) or any(len(row) != hidden for row in out_weights):
            raise ValueError("çıkış ağırlığı (sınıf sayısı x gizli boyut) şeklinde olmalı")
        if len(out_bias) != len(classes):
            raise ValueError("çıkış sapması uzunluğu sınıf sayısıyla uyuşmuyor")
        self.features = list(features)
        self.log_features = set(log_features)
        self.mean = [float(v) for v in mean]
        self.std = [float(v) for v in std]
        self.classes = list(classes)
        self.hidden = hidden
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
        """`rows`: eskiden yeniye sıralı TAM `seq_len` uzunluğunda pencere listesi. {sınıf: olasılık} döner."""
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
