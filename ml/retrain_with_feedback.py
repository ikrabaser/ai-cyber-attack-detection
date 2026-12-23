"""Panel geri bildirimini (insan onay/yanlış-alarm kararları) sensör modeline geri besleme (ML-8).

    python retrain_with_feedback.py data/windows_lycos.csv feedback.csv
    python retrain_with_feedback.py data/windows_lycos.csv feedback.csv --save data/xgb_v2.json --chart figures

Girdi:
  - data/windows_lycos.csv: ML-3'teki (train_xgb.py) AYNI orijinal pencere CSV'si.
  - feedback.csv: Django panelinin `export_ml_features` komutunun CSV çıktısı (bkz. backend/core/
    management/commands/export_ml_features.py) — onaylanmış/yanlış-alarm incident'lerin altındaki
    olayların ham özellikleri + etiket (`attack`/`false_positive`).

ML-4 (lab_eval.py) ile KARIŞTIRILMAMALI: o, modelin KONTROLLÜ lab saldırılarına (koşu günlüğü
etiketiyle) nasıl genellediğini ÖLÇER, hiçbir şeyi yeniden eğitmez. Bu script ise panelin GERÇEK
operasyonel insan kararlarını (kontrollü olmayan, gerçek SOC triage) eğitime KATAR ve öncesi/
sonrasını kıyaslar — farklı bir soru, farklı bir veri/etiket kaynağı; ikisi birbirini tamamlar.

Etiket eşlemesi (feedback.csv -> bu projenin 3 sınıfı, core/dataset.py:CLASSES ile aynı):
  - label=attack         -> cls = feedback satırındaki attack_type (CLASSES'ta değilse ATILIR —
                            ör. "sql_injection": bu modelin zaten hiç sınıfı yok, uydurulmaz)
  - label=false_positive -> cls = "normal" (insan "bu aslında saldırı değilmiş" dedi)
  - başka/boş etiket     -> atlanır (ör. yanlışlıkla --include-unlabeled ile üretilmiş satır)

Kıyas AYNI orijinal test bölmesinde / aynı metriklerle (core/metrics.py) üç sayı üretir:
  1. Eski model (yalnızca orijinal train) -> orijinal test
  2. Eski model -> feedback verisi (varsa): eski model bu veriyi HİÇ görmedi, gerçek genelleme ölçer
  3. Yeni model (orijinal train + feedback) -> orijinal test: feedback eklemek benchmark'ta
     gerilemeye mi sebep oldu, kontrolü

Yeni modelin feedback verisinde (kendi eğitiminde kullandığı veri) AYRICA ölçülmesi BİLEREK
yapılmaz: bu, modeli kendi ezberiyle sınamak olur, iyimser/yanıltıcı bir sayı üretir.

Uyarı: feedback örnek sayısı küçükse (muhtemel: bir bitirme projesi laboratuvarında) sonuçlar bir
İŞARETTİR, istatistiksel olarak güçlü bir kanıt değildir — raporda böyle belirtilmeli (ML-4'ün kendi
uyarısıyla aynı mantık). Hiçbir model dosyasının üstüne otomatik YAZILMAZ: `--save` verilmedikçe
yeni model diskte kalmaz, sensörde kullanılmaz.
"""

import argparse
import csv
import sys
from collections import Counter
from pathlib import Path

import _sensor  # noqa: F401
from dataset import CLASSES, assign_split, load_windows
from features import FEATURES
from metrics import format_report
from train_xgb import evaluate_model, train


def load_feedback(path):
    """feedback.csv (export_ml_features çıktısı) -> (kullanılabilir satır listesi, atlanan sayısı
    sebep bazında Counter). Yalnızca label in {attack, false_positive} VE (attack ise) attack_type
    CLASSES'ta olan, 7 özelliği de sayısal olarak taşıyan satırlar kullanılır — uydurma değer
    üretilmez, atlanan her satır sebebiyle birlikte sayılır."""
    rows = []
    skipped = Counter()
    with open(path, newline="", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            label = r.get("label")
            if label == "attack":
                cls = r.get("attack_type")
                if cls not in CLASSES:
                    skipped[f"bilinmeyen saldırı türü ({cls})"] += 1
                    continue
            elif label == "false_positive":
                cls = "normal"
            else:
                skipped[f"etiketsiz/bilinmeyen etiket ({label})"] += 1
                continue
            try:
                features = {name: float(r[name]) for name in FEATURES}
            except (KeyError, TypeError, ValueError):
                skipped["sayısal özellik eksik/bozuk"] += 1
                continue
            rows.append(dict(features, cls=cls))
    return rows, skipped


def _chart(old_on_test, new_on_test, out_dir):
    """Orijinal test setinde sınıf başına F1: eski vs yeni model (PNG). Yalnızca görsel bir özet —
    raporun asıl kanıtı yukarıdaki metin tablolarıdır, bu grafik onu tekrar etmez, yalnızca özetler."""
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    Path(out_dir).mkdir(parents=True, exist_ok=True)
    x = range(len(CLASSES))
    width = 0.35
    fig, ax = plt.subplots(figsize=(7, 4))
    ax.bar([i - width / 2 for i in x], [old_on_test["per_class"][c]["f1"] for c in CLASSES],
           width, label="eski model")
    ax.bar([i + width / 2 for i in x], [new_on_test["per_class"][c]["f1"] for c in CLASSES],
           width, label="yeni model (+ feedback)")
    ax.set_xticks(list(x))
    ax.set_xticklabels(CLASSES)
    ax.set_ylabel("F1")
    ax.set_ylim(0, 1)
    ax.set_title("Orijinal test setinde sınıf başına F1: eski vs yeni model")
    ax.legend()
    fig.tight_layout()
    out_path = Path(out_dir) / "retrain_f1_comparison.png"
    fig.savefig(out_path, dpi=150)
    plt.close(fig)
    return out_path


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("train_csv", help="ML-3'teki orijinal pencere CSV'si (data/windows_lycos.csv)")
    ap.add_argument("feedback_csv", help="export_ml_features komutunun CSV çıktısı")
    ap.add_argument("--save", help="yeni (feedback eklenmiş) modeli bu dosyaya yaz (JSON)")
    ap.add_argument("--chart", help="bu klasöre karşılaştırma grafiği (PNG) çiz")
    args = ap.parse_args(argv)

    base_rows = assign_split(load_windows(args.train_csv))
    train_rows = [r for r in base_rows if r["split"] == "train"]
    test_rows = [r for r in base_rows if r["split"] == "test"]
    feedback_rows, skipped = load_feedback(args.feedback_csv)

    print(f"orijinal eğitim: {len(train_rows)} pencere, orijinal test: {len(test_rows)} pencere")
    msg = f"feedback: {len(feedback_rows)} kullanılabilir olay"
    if skipped:
        msg += " (atlanan: " + ", ".join(f"{n} {reason}" for reason, n in skipped.items()) + ")"
    print(msg)
    if feedback_rows:
        counts = Counter(r["cls"] for r in feedback_rows)
        print("  sınıf dağılımı: " + ", ".join(f"{c}={counts.get(c, 0)}" for c in CLASSES))
        print("  UYARI: örnek sayısı küçükse sonuçlar bir işarettir, istatistiksel kanıt değildir "
              "(bkz. ML-4'ün aynı uyarısı).")

    old_model = train(train_rows)
    print("\n=== ESKİ MODEL - orijinal test ===")
    old_on_test = evaluate_model(old_model, test_rows)
    print(format_report(old_on_test, CLASSES))

    if feedback_rows:
        print("\n=== ESKİ MODEL - panel geri bildirimi (eski model bunu hiç görmedi) ===")
        print(format_report(evaluate_model(old_model, feedback_rows), CLASSES))
    else:
        print("\n(panel geri bildirimi yok, bu karşılaştırma atlandı)")

    new_on_test = None
    if feedback_rows:
        new_model = train(train_rows + feedback_rows)
        print("\n=== YENİ MODEL (orijinal + feedback) - orijinal test ===")
        new_on_test = evaluate_model(new_model, test_rows)
        print(format_report(new_on_test, CLASSES))
        if args.save:
            new_model.save_model(args.save)
            print(f"\nyeni model yazıldı: {args.save}")
    else:
        print("\n(feedback verisi olmadan yeniden eğitim yapılmadı; --save atlandı)")

    if args.chart:
        if feedback_rows:
            out_path = _chart(old_on_test, new_on_test, args.chart)
            print(f"\ngrafik yazıldı: {out_path}")
        else:
            print("\n(feedback verisi olmadığı için --chart atlandı)")

    return 0


if __name__ == "__main__":
    sys.exit(main())
