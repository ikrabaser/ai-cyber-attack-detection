"""Autoencoder eğitimini terminalde gösterir ve rapor için iki grafik çizer.

    python ae_plots.py data/windows_lycos.csv
    python ae_plots.py data/windows_lycos.csv --out figures

Ne yapar?
  1. autoencoder.py'deki AYNI adımlarla (aynı mimari, aynı tohum = 0, aynı veri bölmesi) ağı eğitir;
     bu sefer scikit-learn'ün `verbose` çıktısı açık, yani her epoch'un kaybı terminale yazılır.
  2. Eşiği aynı yoldan bulur (normal doğrulama hatasının p99'u) ve sensördeki kayıtlı modelin
     (sensor/models/autoencoder.json) eşiğiyle karşılaştırır: aynıysa "canlıdaki model bu" demektir.
  3. İki PNG çizer:
       ae_loss.png   - epoch'a göre eğitim kaybı (öğrenme eğrisi)
       ae_errors.png - test normal pencereleri ve saldırı gruplarının yeniden kurma hatası dağılımı,
                       eşik çizgisiyle birlikte (sağdaki = anormal sayılır)

Sonuçları değiştirmez: hiçbir model dosyasının üstüne yazmaz, yalnızca grafik üretir.
"""

import argparse
import json
import sys
from pathlib import Path

import _sensor  # noqa: F401
from autoencoder import HIDDEN, Scaler, attack_sets, errors, fit_validation_split, threshold
from dataset import assign_split, load_windows

SEED = 0
QUANTILE = 0.99
SAVED_MODEL = Path(__file__).resolve().parent.parent / "sensor" / "models" / "autoencoder.json"

# Histogramda gösterilen saldırı grupları (LycoS etiketi -> grup adı).
GROUPS = {
    "DoS ailesi": ("ddos", "dos_hulk", "dos_goldeneye", "dos_slowloris"),
    "Port tarama": ("portscan",),
    "Kaba kuvvet (Patator)": ("ssh_patator", "ftp_patator"),
    "Web saldırıları ve bot": ("webattack_bruteforce", "webattack_xss", "webattack_sql_injection", "bot"),
}


def train_verbose(fit_rows, seed=SEED, hidden=HIDDEN):
    """autoencoder.train() ile birebir aynı ağ; tek fark verbose=True (epoch kayıpları yazılır)."""
    from sklearn.neural_network import MLPRegressor

    scaler = Scaler(fit_rows)
    z = scaler.transform(fit_rows)
    net = MLPRegressor(hidden_layer_sizes=hidden, activation="tanh", max_iter=200,
                       random_state=seed, verbose=True)
    net.fit(z, z)  # girdi = hedef: ağ girdiyi kendisine benzetmeyi öğrenir
    return scaler, net


def plot_loss(net, path):
    import matplotlib.pyplot as plt

    fig, ax = plt.subplots(figsize=(7, 4))
    ax.plot(range(1, len(net.loss_curve_) + 1), net.loss_curve_, color="#534AB7")
    ax.set_xlabel("Epoch")
    ax.set_ylabel("Eğitim kaybı (kare hata / 2)")
    ax.set_title("Autoencoder öğrenme eğrisi (yalnızca normal pencereler)")
    ax.grid(alpha=0.3)
    fig.tight_layout()
    fig.savefig(path, dpi=200)
    plt.close(fig)


def plot_errors(normal_err, group_err, thr, path):
    import matplotlib.pyplot as plt
    import numpy as np

    floor = 1e-4  # log ölçekte 0 çizilemez
    all_err = np.concatenate([normal_err] + [e for e in group_err.values() if len(e)])
    bins = np.logspace(np.log10(max(all_err.min(), floor)), np.log10(all_err.max()), 60)
    fig, ax = plt.subplots(figsize=(8, 4.5))
    ax.hist(np.maximum(normal_err, floor), bins=bins, density=True, alpha=0.45, color="#888780",
            label=f"Normal (test, n={len(normal_err)})")
    colors = ["#D85A30", "#185FA5", "#1D9E75", "#BA7517"]
    for (name, e), c in zip(group_err.items(), colors):
        if len(e):
            ax.hist(np.maximum(e, floor), bins=bins, density=True, histtype="step", linewidth=1.6,
                    color=c, label=f"{name} (n={len(e)}, eşik üstü %{100 * (e > thr).mean():.0f})")
    ax.axvline(thr, color="black", linestyle="--", linewidth=1.2, label=f"Eşik p99 = {thr:.3f}")
    ax.set_xscale("log")
    ax.set_xlabel("Yeniden kurma hatası (log ölçek)")
    ax.set_ylabel("Yoğunluk")
    ax.set_title("Yeniden kurma hatası dağılımı: eşiğin sağı 'anormal' sayılır")
    ax.legend(fontsize=8)
    fig.tight_layout()
    fig.savefig(path, dpi=200)
    plt.close(fig)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("csv")
    ap.add_argument("--out", default="figures", help="PNG'lerin yazılacağı klasör (varsayılan: figures)")
    args = ap.parse_args(argv)

    import numpy as np
    import matplotlib
    matplotlib.use("Agg")

    rows = assign_split(load_windows(args.csv))
    train_normals = [r for r in rows if r["split"] == "train" and r["cls"] == "normal"]
    fit_rows, val_rows = fit_validation_split(train_normals)
    test_normals = [r for r in rows if r["split"] == "test" and r["cls"] == "normal"]
    sets = attack_sets(rows)
    print(f"eğitim: {len(fit_rows)} normal pencere | eşik (doğrulama): {len(val_rows)} | "
          f"test normal: {len(test_normals)}")
    print(f"mimari 7-{'-'.join(map(str, HIDDEN))}-7, tohum {SEED}; eğitim başlıyor...\n")

    model = train_verbose(fit_rows)
    scaler, net = model
    print(f"\neğitim bitti: {net.n_iter_} epoch, son kayıp {net.loss_curve_[-1]:.5f}")

    thr = threshold(errors(model, val_rows), QUANTILE)
    print(f"eşik (normal doğrulama hatasının p{QUANTILE * 100:g}'u): {thr:.4f}")
    if SAVED_MODEL.exists():
        saved = json.loads(SAVED_MODEL.read_text(encoding="utf-8"))["threshold"]
        same = abs(saved - thr) < 1e-6
        print(f"sensördeki kayıtlı model eşiği: {saved:.4f} -> "
              f"{'AYNI model (canlıda çalışan bu)' if same else 'farklı (kütüphane sürümü farklı olabilir)'}")

    normal_err = np.asarray(errors(model, test_normals))
    group_err = {name: np.asarray(errors(model, [r for l in labels for r in sets.get(l, [])]))
                 for name, labels in GROUPS.items()}
    print(f"\ntest normal yanlış alarm oranı: %{100 * (normal_err > thr).mean():.2f}")
    for name, e in group_err.items():
        print(f"  {name:26} n={len(e):>4}  eşik üstü %{100 * (e > thr).mean():.0f}")

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    plot_loss(net, out / "ae_loss.png")
    plot_errors(normal_err, group_err, thr, out / "ae_errors.png")
    print(f"\ngrafikler yazıldı: {out / 'ae_loss.png'}, {out / 'ae_errors.png'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
