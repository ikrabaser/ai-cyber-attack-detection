"""Eğitilmiş Autoencoder'ı scikit-learn'süz çalıştırır (ML-7 devamı: anomaliyi canlı sensöre bağlama).

Neden ayrı bir yorumlayıcı? `tree_model.py`'deki gerekçenin aynısı: sensör yalnızca standart
kütüphaneyle çalışır, scikit-learn + numpy kurmak onu şişirir. Oysa `MLPRegressor` (7 -> 5 -> 3 ->
5 -> 7, tanh) sadece birkaç ağırlık/sapma matrisidir: her katmanda girdi vektörü matrisle çarpılır,
sapma eklenir, gizli katmanlarda tanh uygulanır (çıktı katmanında UYGULANMAZ, scikit-learn
regresyonda çıktı aktivasyonunu "identity" bırakır). Sonucun girdiden ne kadar uzak olduğu
(ortalama kare hata) eşiği aşarsa pencere "anormal" sayılır.

Model dosyası `ml/autoencoder.py --save` ile üretilir (ölçekleyici ortalama/sapma + ağırlıklar +
seçilen eşik, biçim aşağıdaki `load`). XGBoost'tan farklı olarak ayrı bir "dışa aktar" betiğine
gerek yok: `MLPRegressor.coefs_`/`intercepts_` zaten düz sayı dizileri, bu yüzden `autoencoder.py`
doğrudan sensörün okuyacağı küçük JSON'u yazar.

Birebir aynı sonucu vermek için: scikit-learn `Scaler.transform` gibi önce `log_features`'taki
sayılara `log1p`, sonra (x - ortalama) / sapma uygulanır (bkz. `ml/autoencoder.py` `_matrix`/`Scaler`);
sırası karışırsa hata sayısı tamamen farklı çıkar.
"""

import json
import math

from features import FEATURES


class AutoencoderModel:
    """Yeniden kurma hatası veren, bağımlılıksız sinir ağı yorumlayıcısı."""

    def __init__(self, features, log_features, mean, std, weights, biases, threshold, quantile=None, seed=None):
        if list(features) != list(FEATURES):
            raise ValueError(
                f"model özellik sırası sensörünkiyle uyuşmuyor: {list(features)} != {list(FEATURES)}"
            )
        if len(mean) != len(features) or len(std) != len(features):
            raise ValueError("ortalama/sapma uzunluğu özellik sayısıyla uyuşmuyor")
        if len(weights) != len(biases):
            raise ValueError("her ağırlık matrisi için bir sapma vektörü gerekir")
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

    def _scaled(self, row):
        x = []
        for i, name in enumerate(self.features):
            v = float(row[name])
            if name in self.log_features:
                v = math.log1p(v)
            x.append((v - self.mean[i]) / self.std[i])
        return x

    def _forward(self, x):
        """Katman katman: dot + sapma, gizli katmanlarda tanh, çıktı katmanında yok (identity)."""
        a = x
        last = len(self.weights) - 1
        for i, (w, b) in enumerate(zip(self.weights, self.biases)):
            z = [sum(a[j] * w[j][k] for j in range(len(a))) + b[k] for k in range(len(b))]
            a = z if i == last else [math.tanh(v) for v in z]
        return a

    def error(self, row):
        """Pencere başına yeniden kurma hatası (ortalama kare hata, ölçeklenmiş özellikler üzerinden)."""
        x = self._scaled(row)
        y = self._forward(x)
        return sum((xi - yi) ** 2 for xi, yi in zip(x, y)) / len(x)

    def is_anomaly(self, row):
        return self.error(row) > self.threshold
