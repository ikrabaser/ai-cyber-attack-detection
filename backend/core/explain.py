"""Açıklanabilir Yapay Zekâ (XAI): sensör katmanının üç modelinin (XGBoost, Autoencoder, LSTM) BİR
OLAYI neden böyle sınıflandırdığını özellik bazında açıklar. core/whatif.py ile aynı ilke: her
fonksiyon saf/deterministiktir, LLM çağırmaz, uydurma sayı üretmez — yalnızca gerçek model
ağırlıkları üzerinde gerçek bir hesaplama yapar. CyberGuard (core/copilot.py) bu modülün
ÇIKTISINI bir araç sonucu olarak alır ve YALNIZCA burada hesaplanan gerçek sayıları Türkçeye
çevirip yorumlar; kendi tahminini üretmez (bkz. core/whatif.py modül docstring'i — aynı desen).

Üç model üç farklı "açıklama" biçimi gerektirir, üçü de burada:

1. XGBoost -> gerçek Shapley değerleri (kaba kuvvetle, YAKLAŞIK değil TAM): `shap` kütüphanesinin
   hızlı TreeSHAP algoritmasını (Lundberg 2018) burada YENİDEN TÜRETMİYORUZ — o algoritma her
   ağaç düğümünde kaç eğitim örneğinin geçtiğini ("cover") gerektirir, bizim dışa aktarılan
   model dosyamızda (ml/export_model.py çıktısı) bu bilgi YOK (bkz. sensor/models/xgb.json).
   Bunun yerine Shapley değerinin KENDİ TANIMINI kaba kuvvetle uyguluyoruz: 7 özellik olduğu için
   2^7=128 alt küme var, her biri için modeli bir kez çalıştırıyoruz (hızlı: 128 x 600 ağaç ~
   trivial). Bir özelliğin "alt kümede OLMAMASI", XGBoost'un zaten eğitimde öğrendiği eksik-değer
   (NaN) davranışıyla temsil edilir (bkz. ml_explain_models.TreeModel._leaf) — ayrıca bir
   "arka plan veri seti" uydurmaya gerek kalmaz. Bu YAKLAŞIK bir SHAP değeri DEĞİL, Shapley
   değerinin matematiksel tanımının tam (kaba kuvvet) hesabıdır; yalnızca "özelliğin bilinmemesi"
   XGBoost'un NaN yönlendirmesiyle tanımlanmıştır (bu, TreeSHAP'ın "path-dependent" varyantına
   benzer bir seçimdir, ama algoritması FARKLIDIR — kaba kuvvettir, polinom zamanlı özyineleme
   değildir). Hesap MARGIN (softmax ÖNCESİ ham puan) uzayında yapılır, OLASILIK uzayında DEĞİL —
   çünkü ağaç topluluğunun çıktısı yalnızca margin uzayında doğrusal/toplanabilir (softmax'tan
   SONRA toplanabilirlik özelliği kaybolur); `shap` kütüphanesinin TreeExplainer'ı da varsayılan
   olarak aynı nedenle margin uzayını açıklar.

2. Autoencoder -> SHAP YOK, çünkü gerekmez: yeniden kurma hatası zaten TANIM GEREĞİ özellik
   başına kare hataların toplamı (bkz. ml_explain_models.AutoencoderModel.error). Yani "hangi
   özellik hataya ne kadar katkıda bulundu" sorusunun cevabı bir YAKLAŞIKLAMA değil, toplamın
   kendisini oluşturan TAM terimlerdir — SHAP'a gerek yok, zaten doğrusal ayrıştırılabilir.

3. LSTM -> ne SHAP ne de bire bir hata ayrıştırması: dizi girdili, sıfırdan NumPy ile yazılmış bir
   model için standart SHAP (DeepExplainer: TensorFlow/PyTorch gerektirir; KernelExplainer: ekstra
   `shap` bağımlılığı + yaklaşık/örneklemeli) burada kullanılmıyor (bkz. proje kararı). Bunun
   yerine PENCERE BAZLI DUYARLILIK ANALİZİ: dizideki her zaman penceresi sırayla "nötr" bir pencere
   ile değiştirilir (bkz. `lstm_window_sensitivity`), model yeniden çalıştırılır, tahmin ne kadar
   değişti ölçülür — tam deterministik, model-agnostik, ekstra bağımlılık gerektirmez.
"""

import math
from functools import lru_cache

from . import ml_explain_models as em


def _subset_row(features, feature_names, mask):
    """mask'taki (bit i -> feature_names[i] alt kümede VAR) özellikleri olduğu gibi, diğerlerini
    float('nan') (bilinmiyor) olarak taşıyan bir satır üretir."""
    row = {}
    for i, name in enumerate(feature_names):
        row[name] = features[name] if (mask >> i) & 1 else float("nan")
    return row


@lru_cache(maxsize=1)
def _shapley_weights(n):
    """w(s) = s!(n-s-1)!/n! — s = alt kümedeki (i hariç) özellik sayısı. n sabit (7) olduğundan
    önbelleğe alınır; `s` 0..n-1 için bir liste döner."""
    return [math.factorial(s) * math.factorial(n - s - 1) / math.factorial(n) for s in range(n)]


def xgb_shap_values(features):
    """Bir olayın XGBoost özellik vektörü için TAM (kaba kuvvet) Shapley değerlerini, 3 sınıfın
    (normal/port_scan/brute_force) HER BİRİ için, margin (ham puan) uzayında hesaplar.

    `features`: {özellik_adı: sayı} — en az ml_explain_models.FEATURES'taki 7 anahtarı içermeli
    (fazlası varsa [ör. window_start, top_port] yok sayılır).

    Döner: {"error": "..."} (model dosyası yoksa) ya da:
    {
      "classes": [...], "feature_values": {...},
      "base_value": {sınıf: taban margin (tüm özellikler bilinmiyor)},
      "full_margin": {sınıf: tam margin (tüm özellikler biliniyor)},
      "shap_values": {sınıf: [{"feature": ..., "value": ...}, ...]},  # |değer| azalan sırada
      "predicted_class": en yüksek full_margin'li sınıf,
    }
    Her sınıf için: base_value + sum(shap_values) == full_margin (verifiability — bkz. testler)."""
    model = em.load_xgb()
    if model is None:
        return {"error": "xgb modeli yüklenemedi (backend/core/ml_models/xgb.json eksik)"}

    names = model.features
    n = len(names)
    try:
        row = {name: float(features[name]) for name in names}
    except (KeyError, TypeError, ValueError) as exc:
        return {"error": f"özellik eksik ya da sayısal değil: {exc}"}

    classes = model.classes
    n_classes = len(classes)

    # 2^n alt kümenin TAMAMI için modeli bir kez çalıştır (bkz. modül docstring'i — kaba kuvvet).
    v = [None] * (1 << n)
    for mask in range(1 << n):
        v[mask] = model.margins(_subset_row(row, names, mask))

    weights = _shapley_weights(n)
    phi = [[0.0] * n_classes for _ in range(n)]
    full_mask = (1 << n) - 1
    for i in range(n):
        bit = 1 << i
        for mask in range(1 << n):
            if mask & bit:
                continue  # S, i'yi İÇERMEMELİ (phi_i, S'ye i EKLEMENİN katkısını ölçer)
            s = bin(mask).count("1")
            w = weights[s]
            with_i = v[mask | bit]
            without_i = v[mask]
            for c in range(n_classes):
                phi[i][c] += w * (with_i[c] - without_i[c])

    base_value = v[0]
    full_margin = v[full_mask]
    shap_values = {}
    for c, cls in enumerate(classes):
        rows = sorted(
            ({"feature": names[i], "value": phi[i][c]} for i in range(n)),
            key=lambda r: -abs(r["value"]),
        )
        shap_values[cls] = rows

    return {
        "classes": classes,
        "feature_values": row,
        "base_value": dict(zip(classes, base_value)),
        "full_margin": dict(zip(classes, full_margin)),
        "shap_values": shap_values,
        "predicted_class": classes[full_margin.index(max(full_margin))],
    }


def autoencoder_error_breakdown(features):
    """Bir olayın (ölçeklenmiş uzayda) yeniden kurma hatasını, bu hataya TOPLAM olarak eşit olan
    özellik bazlı TAM terimlere ayrıştırır (bkz. modül docstring'i — burada YAKLAŞIKLAMA yok,
    `ml_explain_models.AutoencoderModel.error`'ın zaten ne hesapladığının açık bir dökümüdür).

    `features`: {özellik_adı: sayı} (fazla anahtar yok sayılır).

    Döner: {"error": "..."} ya da:
    {
      "total_error": ortalama kare hata (sensor/rules.py'nin eşikle KARŞILAŞTIRDIĞI sayının aynısı),
      "threshold": modelin eşiği, "ratio_to_threshold": total_error/threshold,
      "is_anomaly": total_error > threshold,
      "breakdown": [{"feature", "squared_error", "share"}, ...]  # squared_error azalan sırada,
                   share'lerin toplamı 1.0 (bkz. testler) — hangi özelliğin hataya ne KADAR
                   katkıda bulunduğunun tam (yaklaşık değil) payı.
      "feature_values": girdi, ölçeklenmemiş.
    }
    Not: squared_error'lar ÖLÇEKLENMİŞ (log1p + standardize edilmiş) uzaydadır — modelin fiilen
    "gördüğü" uzay budur; ham birimlere (ör. saniye, bayt) geri çevrilmez, çünkü eşik kararı da
    bu ölçeklenmiş uzayda verilir (bkz. ml/autoencoder.py Scaler)."""
    model = em.load_autoencoder()
    if model is None:
        return {"error": "autoencoder modeli yüklenemedi (backend/core/ml_models/autoencoder.json eksik)"}

    try:
        row = {name: float(features[name]) for name in model.features}
    except (KeyError, TypeError, ValueError) as exc:
        return {"error": f"özellik eksik ya da sayısal değil: {exc}"}

    x = model.scaled(row)
    y = model.forward(x)
    per_feature = [(xi - yi) ** 2 for xi, yi in zip(x, y)]
    error_sum = sum(per_feature)
    total_error = error_sum / len(per_feature)  # AutoencoderModel.error ile BİREBİR aynı tanım

    breakdown = sorted(
        (
            {
                "feature": name,
                "squared_error": e,
                "share": (e / error_sum) if error_sum else 0.0,
            }
            for name, e in zip(model.features, per_feature)
        ),
        key=lambda r: -r["squared_error"],
    )

    return {
        "total_error": total_error,
        "threshold": model.threshold,
        "ratio_to_threshold": (total_error / model.threshold) if model.threshold else None,
        "is_anomaly": total_error > model.threshold,
        "breakdown": breakdown,
        "feature_values": row,
    }
