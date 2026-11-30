"""Sıfırdan (yalnızca NumPy) bir LSTM sınıflandırıcı (ML-6): artık tek pencereye değil, dizilere bakan
ilk model.

    python lstm.py data/windows_lycos.csv [--seq-len 5] [--hidden 8] [--epochs 60]

XGBoost (train_xgb.py) ve autoencoder (autoencoder.py) HER ZAMAN tek bir pencereye bakıyor. Bu script
`lstm_sequences.py`'nin ürettiği ardışık pencere dizilerini kullanan ilk model: dizinin etiketi SON
penceresinin sınıfı (bkz. lstm_sequences.py'deki kural).

Neden NumPy'den sıfırdan, PyTorch/TensorFlow değil: bu projenin diğer tüm "öğrenen" parçaları (PSO, ACO,
Transformer, word2vec/GloVe/fastText) elle türetilmiş hesaplarla yazıldı; aynı tutarlılık burada da
istendi. Model küçük (gizli boyut varsayılan 8), saf NumPy'de saniyeler içinde eğitilir.

Mimari: standart LSTM hücresi (unutma/girdi/çıktı kapıları + hücre durumu), DİZİNİN SON adımındaki gizli
durumdan (h_T) tek doğrusal katmanla sınıflara. Eğitim: softmax + çapraz entropi kaybı, Adam optimizer,
tam BPTT (zaman içinde geri yayılım) — hepsi elle türetilmiş, toplu (batch) vektörleştirilmiş (örnek
başına Python döngüsü yok, yalnızca zaman adımı başına).

Doğruluk kontrolü: `test_lstm.py` sayısal (sonlu-fark) gradyan kontrolü içerir — elle türetilen geri
yayılımın gerçekten doğru türevi hesapladığını küçük rastgele bir ağ üzerinde ispatlar.

Ölçekleme: her özellik eğitim dizilerinin ortalama/std'siyle standartlaştırılır (yalnızca eğitimden
öğrenilir — autoencoder.py'deki Scaler ile aynı mantık); uzun kuyruklu sayılar (n_conns, n_dst_ports,
n_dst_hosts, mean_duration, mean_bytes) önce log1p ile sıkıştırılır.

Sınıf dengesizliği: train_xgb.py'deki gibi `balanced_weights` (nadir sınıfın hatası daha pahalı).

Hiperparametreler SABİT, test setine bakarak ayarlanmadı (train_xgb.py'deki gerekçenin aynısı).

Kararsızlık: ağırlıklar rastgele başlatıldığı için sonuç tohuma (seed) göre biraz değişir; autoencoder.py
gibi birden çok tohumla eğitilip ortalama/en iyi/en kötü macro-F1 raporlanır, detaylı rapor en iyi tohum
için basılır.

Dürüst sınır: buradaki metrikler yalnızca LSTM'in KENDİ test dizileri üzerinde. Kurallar ve XGBoost tek
pencere üzerinde çalışıyor; aynı "dizi sonu" alt kümesine göre filtrelenmiş halleri henüz yok, yani burada
üçünü doğrudan yan yana koyan TEK bir tablo yok (örnek sayıları farklı). Adil bir üçlü kıyas için
`lstm_sequences.py`'nin dizi-sonu pencerelerinin kaynak satırlarını da döndürmesi gerekir; bu, olası bir
sonraki adım (ML-6 bonus) olarak bırakıldı.
"""

import argparse
import json
from collections import Counter

import numpy as np

import _sensor  # noqa: F401
from dataset import CLASSES, assign_split, load_windows
from features import FEATURES
from lstm_sequences import SEQ_LEN, build_sequences
from metrics import evaluate, format_report

LOG_FEATURES = {"n_conns", "n_dst_ports", "n_dst_hosts", "mean_duration", "mean_bytes"}
HIDDEN = 8
EPOCHS = 60
LR = 0.05
BATCH = 64
SEEDS = (0, 1, 2)


def _log_transform(X):
    """(n, seq_len, özellik) -> aynı şekil, uzun kuyruklu sütunlar log1p ile sıkıştırılmış."""
    out = np.array(X, dtype=float)
    for i, f in enumerate(FEATURES):
        if f in LOG_FEATURES:
            out[..., i] = np.log1p(out[..., i])
    return out


class Scaler:
    """Ortalama/std yalnızca TRAIN dizilerinden öğrenilir (autoencoder.py'deki Scaler ile aynı mantık)."""

    def __init__(self, X):
        flat = X.reshape(-1, X.shape[-1])
        self.mean = flat.mean(axis=0)
        self.std = flat.std(axis=0)
        self.std[self.std == 0] = 1.0

    def transform(self, X):
        return (X - self.mean) / self.std


def balanced_weights(y, classes=CLASSES):
    """train_xgb.py ile aynı: toplam / (sınıf sayısı x o sınıfın örnek sayısı)."""
    counts = Counter(y)
    n, k = len(y), len(counts)
    return np.array([n / (k * counts[c]) for c in y])


def encode(y, classes=CLASSES):
    return np.array([classes.index(c) for c in y])


def _sigmoid(z):
    return 1.0 / (1.0 + np.exp(-np.clip(z, -30, 30)))


def _softmax(z):
    z = z - z.max(axis=1, keepdims=True)
    e = np.exp(z)
    return e / e.sum(axis=1, keepdims=True)


class LSTM:
    """Tek katmanlı LSTM + doğrusal çıkış katmanı. Yalnızca SON zaman adımının gizli durumu (h_T)
    sınıflandırmaya girer (dizinin etiketi son penceresinin sınıfı olduğu için)."""

    def __init__(self, n_features, hidden, n_classes, seed=0):
        rng = np.random.default_rng(seed)
        scale = 1.0 / np.sqrt(hidden + n_features)
        # W satır sırası: [unutma; girdi; çıktı; aday] kapıları, her biri `hidden` satır.
        self.W = rng.normal(0, scale, (4 * hidden, hidden + n_features))
        self.b = np.zeros(4 * hidden)
        self.b[0:hidden] = 1.0  # unutma kapısı başta hafif açık (yaygın pratik, öğrenmeyi kolaylaştırır)
        self.Wy = rng.normal(0, 1.0 / np.sqrt(hidden), (n_classes, hidden))
        self.by = np.zeros(n_classes)
        self.hidden = hidden
        self.n_features = n_features

    def params(self):
        return {"W": self.W, "b": self.b, "Wy": self.Wy, "by": self.by}

    def forward(self, X):
        """X: (n, seq_len, n_features). (logits, son gizli durum h_T, geri yayılım için önbellek) döner."""
        H = self.hidden
        n, seq_len, _ = X.shape
        h = np.zeros((n, H))
        c = np.zeros((n, H))
        cache = []
        for t in range(seq_len):
            x_t = X[:, t, :]
            concat = np.concatenate([h, x_t], axis=1)
            z = concat @ self.W.T + self.b
            f = _sigmoid(z[:, 0:H])
            i = _sigmoid(z[:, H:2 * H])
            o = _sigmoid(z[:, 2 * H:3 * H])
            g = np.tanh(z[:, 3 * H:4 * H])
            c_new = f * c + i * g
            h_new = o * np.tanh(c_new)
            cache.append((x_t, h, c, f, i, o, g, c_new))
            h, c = h_new, c_new
        logits = h @ self.Wy.T + self.by
        return logits, h, cache

    def backward(self, cache, h_final, logits, y_idx, weights):
        """Çapraz entropi + softmax'ın ağırlıklı ortalama kaybına göre tüm parametre gradyanları."""
        H = self.hidden
        n = logits.shape[0]
        probs = _softmax(logits)
        onehot = np.zeros_like(probs)
        onehot[np.arange(n), y_idx] = 1.0
        dlogits = (probs - onehot) * weights[:, None] / n  # (n, n_classes)

        dWy = dlogits.T @ h_final
        dby = dlogits.sum(axis=0)
        dh_next = dlogits @ self.Wy  # yalnızca SON adıma giriyor (çıktı katmanı sadece h_T'yi kullanıyor)
        dc_next = np.zeros((n, H))

        dW = np.zeros_like(self.W)
        db = np.zeros_like(self.b)

        for x_t, h_prev, c_prev, f, i, o, g, c_new in reversed(cache):
            tanh_c = np.tanh(c_new)
            do = dh_next * tanh_c
            dc = dh_next * o * (1 - tanh_c ** 2) + dc_next
            df = dc * c_prev
            di = dc * g
            dg = dc * i
            dc_prev = dc * f

            dz_f = df * f * (1 - f)
            dz_i = di * i * (1 - i)
            dz_o = do * o * (1 - o)
            dz_g = dg * (1 - g ** 2)
            dz = np.concatenate([dz_f, dz_i, dz_o, dz_g], axis=1)  # (n, 4H)

            concat = np.concatenate([h_prev, x_t], axis=1)
            dW += dz.T @ concat
            db += dz.sum(axis=0)

            dconcat = dz @ self.W
            dh_next = dconcat[:, :H]
            dc_next = dc_prev

        return {"W": dW, "b": db, "Wy": dWy, "by": dby}

    def loss(self, X, y_idx, weights):
        """(kayıp, (logits, h_final, cache)) döner — ikincisi `backward` için yeniden kullanılabilir."""
        logits, h_final, cache = self.forward(X)
        probs = _softmax(logits)
        nll = -np.log(np.clip(probs[np.arange(len(y_idx)), y_idx], 1e-12, 1.0))
        return float((nll * weights).sum() / len(y_idx)), (logits, h_final, cache)


class Adam:
    """Standart Adam: her parametre için ayrı adaptif öğrenme oranı (1. ve 2. moment ortalamaları)."""

    def __init__(self, params, lr=LR, beta1=0.9, beta2=0.999, eps=1e-8):
        self.lr, self.b1, self.b2, self.eps = lr, beta1, beta2, eps
        self.m = {k: np.zeros_like(v) for k, v in params.items()}
        self.v = {k: np.zeros_like(v) for k, v in params.items()}
        self.t = 0

    def step(self, params, grads):
        self.t += 1
        for k in params:
            self.m[k] = self.b1 * self.m[k] + (1 - self.b1) * grads[k]
            self.v[k] = self.b2 * self.v[k] + (1 - self.b2) * (grads[k] ** 2)
            m_hat = self.m[k] / (1 - self.b1 ** self.t)
            v_hat = self.v[k] / (1 - self.b2 ** self.t)
            params[k] -= self.lr * m_hat / (np.sqrt(v_hat) + self.eps)


def train(X, y, hidden=HIDDEN, epochs=EPOCHS, lr=LR, batch=BATCH, seed=0, classes=CLASSES):
    """X: (n, seq_len, n_features) ölçeklenmiş dizi; y: sınıf adı listesi. Eğitilmiş model döner."""
    n_features = X.shape[-1]
    model = LSTM(n_features, hidden, len(classes), seed=seed)
    y_idx = encode(y, classes)
    weights = balanced_weights(y, classes)
    opt = Adam(model.params(), lr=lr)
    rng = np.random.default_rng(seed)

    n = len(X)
    for _epoch in range(epochs):
        order = rng.permutation(n)
        for start in range(0, n, batch):
            idx = order[start:start + batch]
            logits, h_final, cache = model.forward(X[idx])
            grads = model.backward(cache, h_final, logits, y_idx[idx], weights[idx])
            opt.step(model.params(), grads)
    return model


def predict(model, X):
    logits, _, _ = model.forward(X)
    return logits.argmax(axis=1)


def evaluate_model(model, X, y, classes=CLASSES):
    y_pred = [classes[i] for i in predict(model, X)]
    return evaluate(list(y), y_pred, classes)


def _prepare(csv_path, seq_len):
    """CSV -> (X_train, y_train, X_test, y_test, toplam dizi sayısı). Ölçekleyici yalnızca train'den öğrenir."""
    rows = assign_split(load_windows(csv_path))
    X_raw, y, split = build_sequences(rows, seq_len=seq_len)
    X_raw = _log_transform(X_raw)
    y = np.array(y)
    train_mask = np.array([s == "train" for s in split])
    test_mask = np.array([s == "test" for s in split])
    scaler = Scaler(X_raw[train_mask])
    X = scaler.transform(X_raw)
    return X[train_mask], y[train_mask], X[test_mask], y[test_mask], len(X)


def run(csv_path, seq_len=SEQ_LEN, hidden=HIDDEN, epochs=EPOCHS, seeds=SEEDS):
    """(X_train, y_train, X_test, y_test, toplam dizi, tohum başına `metrics.evaluate` sonucu) döner."""
    X_train, y_train, X_test, y_test, total = _prepare(csv_path, seq_len)
    results = [evaluate_model(train(X_train, y_train, hidden=hidden, epochs=epochs, seed=s), X_test, y_test)
               for s in seeds]
    return X_train, y_train, X_test, y_test, total, results


def summarize(results):
    """Tohumlar arası macro-F1: ortalama, en kötü, en iyi (autoencoder.py'deki summarize ile aynı fikir)."""
    f1s = [r["macro_f1"] for r in results]
    return {"mean": sum(f1s) / len(f1s), "min": min(f1s), "max": max(f1s)}


def export(rows, seq_len=SEQ_LEN, hidden=HIDDEN, epochs=EPOCHS, seed=0, classes=CLASSES):
    """Canlıya konacak TEK modeli (ağırlıklar + ölçekleyici) düz bir sözlüğe çevirir. `rows`:
    `assign_split(load_windows(csv))` çıktısı (autoencoder.py'deki export(rows, ...) ile aynı imza).

    XGBoost'taki gibi ayrı bir "dışa aktar" adımı yok: `LSTM.params()` zaten düz NumPy dizileri,
    `.tolist()` ile JSON'a yazılabilir hale gelir (autoencoder.py'deki export() ile aynı fikir).
    Ölçekleyici yalnızca TRAIN dizilerinden öğrenilir (_prepare ile birebir aynı mantık; scaler nesnesi
    de ayrıca lazım olduğu için burada _prepare çağrılmaz, aynı adımlar tek seferde tekrarlanır).
    """
    X_raw, y, split = build_sequences(rows, seq_len=seq_len)
    X_raw = _log_transform(X_raw)
    y = np.array(y)
    train_mask = np.array([s == "train" for s in split])
    scaler = Scaler(X_raw[train_mask])
    X_train = scaler.transform(X_raw[train_mask])
    model = train(X_train, y[train_mask], hidden=hidden, epochs=epochs, seed=seed, classes=classes)
    return {
        "features": list(FEATURES),
        "log_features": list(LOG_FEATURES),
        "mean": scaler.mean.tolist(),
        "std": scaler.std.tolist(),
        "classes": list(classes),
        "hidden": hidden,
        "seq_len": seq_len,
        "weights": model.W.tolist(),
        "bias": model.b.tolist(),
        "out_weights": model.Wy.tolist(),
        "out_bias": model.by.tolist(),
        "seed": seed,
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("csv")
    ap.add_argument("--seq-len", type=int, default=SEQ_LEN)
    ap.add_argument("--hidden", type=int, default=HIDDEN)
    ap.add_argument("--epochs", type=int, default=EPOCHS)
    ap.add_argument("--save", help="canlıya konacak TEK modeli bu dosyaya yaz (JSON, sensor/lstm_model.py okur)")
    ap.add_argument("--seed", type=int, default=0, help="--save ile: ağın rastgele başlangıcı (varsayılan 0)")
    args = ap.parse_args(argv)

    X_train, y_train, X_test, y_test, total, results = run(
        args.csv, seq_len=args.seq_len, hidden=args.hidden, epochs=args.epochs)
    print(f"dizi uzunluğu {args.seq_len}, toplam dizi {total}, eğitim {len(X_train)}, test {len(X_test)}")

    stat = summarize(results)
    print(f"\nmacro-F1 (tohum={SEEDS}): ortalama {stat['mean']:.3f}, en kötü {stat['min']:.3f}, "
          f"en iyi {stat['max']:.3f}")

    best = max(range(len(results)), key=lambda i: results[i]["macro_f1"])
    print(f"\n=== LSTM - TEST (tohum {SEEDS[best]}, en iyi macro-F1) ===")
    print(format_report(results[best], CLASSES))

    if args.save:
        rows = assign_split(load_windows(args.csv))
        out = export(rows, seq_len=args.seq_len, hidden=args.hidden, epochs=args.epochs, seed=args.seed)
        with open(args.save, "w", encoding="utf-8") as fh:
            json.dump(out, fh)
        print(f"\nmodel yazıldı: {args.save} (dizi uzunluğu {args.seq_len}, gizli boyut {args.hidden})")


if __name__ == "__main__":
    main()
