import unittest

import numpy as np

import dataset as ds
import lstm
from lstm_sequences import build_sequences


def row(label, ws, day="Friday", src="10.0.0.1", share=1.0, **kw):
    r = {"day": day, "src_ip": src, "window_start": ws, "n_conns": 1, "n_dst_ports": 1, "n_dst_hosts": 1,
         "fail_ratio": 0.0, "mean_duration": 1.0, "mean_bytes": 100.0, "top_port_share": 1.0,
         "top_port": 80, "top_dst_host": "10.0.0.9", "label": label, "label_share": share, "n_flows": 1}
    r.update(kw)
    return r


def toy_rows(n=60):
    """Ayrışabilir oyuncak veri, test_train_xgb.py'deki toy_rows ile aynı fikir, ama zaman sıralı
    diziler halinde: taramanın pencereleri hep taramanın, bruteforce'un hep bruteforce'un yanında."""
    rows = []
    rows += [row("portscan", 1000 + i * 10, src="172.16.0.1", n_conns=40 + i, n_dst_ports=30 + i,
                  fail_ratio=1.0, top_port_share=0.05, mean_bytes=0.0) for i in range(n)]
    rows += [row("benign", 1000 + i * 10, src="172.16.0.2", n_conns=1 + i % 3, mean_bytes=500.0 + i)
             for i in range(n)]
    rows += [row("ssh_patator", 1000 + i * 10, src="172.16.0.3", n_conns=12 + i % 5, mean_duration=5.0,
                  top_port_share=0.95, fail_ratio=0.5) for i in range(n)]
    return rows


class WeightTests(unittest.TestCase):
    def test_balanced_weights_equalise_class_totals(self):
        y = ["normal"] * 90 + ["port_scan"] * 10
        w = lstm.balanced_weights(y)
        total = {"normal": 0.0, "port_scan": 0.0}
        for c, wi in zip(y, w):
            total[c] += wi
        self.assertAlmostEqual(total["normal"], total["port_scan"])

    def test_rare_class_gets_larger_weight(self):
        w = lstm.balanced_weights(["normal"] * 99 + ["port_scan"])
        self.assertGreater(w[-1], w[0] * 50)

    def test_encode_follows_classes_order(self):
        self.assertEqual(lstm.encode(["port_scan", "normal", "brute_force"]).tolist(), [1, 0, 2])


class LogTransformTests(unittest.TestCase):
    def test_only_long_tailed_features_are_log_transformed(self):
        from features import FEATURES

        seq = [[1.0] * len(FEATURES)]
        out = lstm._log_transform([seq])[0][0]
        for i, f in enumerate(FEATURES):
            expected = np.log1p(1.0) if f in lstm.LOG_FEATURES else 1.0
            self.assertAlmostEqual(out[i], expected)


class ScalerTests(unittest.TestCase):
    def test_mean_and_std_come_only_from_the_given_rows(self):
        train = np.array([[[0.0, 10.0]], [[2.0, 10.0]]])  # (n=2, seq_len=1, özellik=2)
        scaler = lstm.Scaler(train)
        np.testing.assert_allclose(scaler.mean, [1.0, 10.0])

        other = np.array([[[100.0, 100.0]]])
        z = scaler.transform(other)
        # ölçekleyici `other`'ı hiç görmedi; dönüşüm hâlâ train'in ortalama/std'sine göre.
        self.assertGreater(z[0, 0, 0], 10)

    def test_constant_feature_does_not_divide_by_zero(self):
        train = np.array([[[5.0]], [[5.0]]])
        scaler = lstm.Scaler(train)
        z = scaler.transform(train)
        np.testing.assert_allclose(z, 0.0)


class GradientCheckTests(unittest.TestCase):
    def test_analytic_gradients_match_numerical_finite_differences(self):
        """Elle türetilen BPTT'nin doğru türev hesapladığının ispatı: her parametrenin her elemanı için
        sonlu-fark (merkezi fark) ile sayısal gradyan, analitik gradyanla karşılaştırılır."""
        rng = np.random.default_rng(0)
        n, seq_len, n_features, hidden, n_classes = 4, 3, 3, 2, 2
        X = rng.normal(size=(n, seq_len, n_features))
        y_idx = np.array([0, 1, 0, 1])
        weights = np.array([1.0, 0.5, 1.5, 1.0])
        model = lstm.LSTM(n_features, hidden, n_classes, seed=1)

        logits, h_final, cache = model.forward(X)
        grads = model.backward(cache, h_final, logits, y_idx, weights)

        eps = 1e-5
        for name, grad in grads.items():
            param = getattr(model, name)
            it = np.nditer(param, flags=["multi_index"])
            for _ in it:
                idx = it.multi_index
                orig = param[idx]
                param[idx] = orig + eps
                loss_plus, _ = model.loss(X, y_idx, weights)
                param[idx] = orig - eps
                loss_minus, _ = model.loss(X, y_idx, weights)
                param[idx] = orig
                numeric = (loss_plus - loss_minus) / (2 * eps)
                self.assertAlmostEqual(
                    numeric, grad[idx], places=4,
                    msg=f"{name}{idx}: sayısal={numeric:.6f} analitik={grad[idx]:.6f}")


class ModelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        rows = ds.assign_split(toy_rows())
        X_raw, y, split = build_sequences(rows, seq_len=5)
        X_raw = lstm._log_transform(X_raw)
        y = np.array(y)
        train_mask = np.array([s == "train" for s in split])
        test_mask = np.array([s == "test" for s in split])
        cls.scaler = lstm.Scaler(X_raw[train_mask])
        X = cls.scaler.transform(X_raw)
        cls.X_train, cls.y_train = X[train_mask], y[train_mask]
        cls.X_test, cls.y_test = X[test_mask], y[test_mask]
        cls.model = lstm.train(cls.X_train, cls.y_train, hidden=4, epochs=40, seed=0)

    def test_learns_separable_toy_sequences(self):
        pred = [ds.CLASSES[i] for i in lstm.predict(self.model, self.X_test)]
        self.assertEqual(pred, list(self.y_test))

    def test_evaluate_model_reports_macro_f1_one(self):
        res = lstm.evaluate_model(self.model, self.X_test, self.y_test)
        self.assertEqual(res["macro_f1"], 1.0)
        self.assertEqual(res["accuracy"], 1.0)

    def test_same_seed_gives_same_predictions(self):
        again = lstm.train(self.X_train, self.y_train, hidden=4, epochs=40, seed=0)
        self.assertEqual(lstm.predict(again, self.X_test).tolist(),
                          lstm.predict(self.model, self.X_test).tolist())

    def test_forward_logit_shape_matches_classes(self):
        logits, h_final, _ = self.model.forward(self.X_test[:3])
        self.assertEqual(logits.shape, (3, len(ds.CLASSES)))
        self.assertEqual(h_final.shape, (3, 4))


class ExportTests(unittest.TestCase):
    """`export()` (ML-7 devamı): canlıya konacak TEK modelin `sensor/lstm_model.py` ile uyumu."""

    @classmethod
    def setUpClass(cls):
        cls.rows = ds.assign_split(toy_rows())

    def test_export_keeps_feature_order_and_shapes(self):
        out = lstm.export(self.rows, seed=0, hidden=4)
        self.assertEqual(out["features"], list(lstm.FEATURES))
        self.assertEqual(out["hidden"], 4)
        self.assertEqual(out["seq_len"], 5)
        self.assertEqual(out["classes"], ds.CLASSES)
        self.assertEqual(len(out["weights"]), 4 * 4)
        self.assertEqual(len(out["weights"][0]), 4 + len(lstm.FEATURES))
        self.assertEqual(len(out["out_weights"]), len(ds.CLASSES))

    def test_export_is_reproducible_for_the_same_seed(self):
        a = lstm.export(self.rows, seed=2, hidden=4)
        b = lstm.export(self.rows, seed=2, hidden=4)
        self.assertEqual(a["weights"], b["weights"])
        self.assertEqual(a["mean"], b["mean"])

    def test_exported_model_matches_numpy_forward_on_the_same_sequence(self):
        from lstm_model import LstmModel

        out = lstm.export(self.rows, seed=0, hidden=4)
        pure = LstmModel(out["features"], out["log_features"], out["mean"], out["std"], out["classes"],
                          out["hidden"], out["seq_len"], out["weights"], out["bias"],
                          out["out_weights"], out["out_bias"])
        src_rows = sorted((r for r in self.rows if r["src_ip"] == "172.16.0.1" and r["split"] == "test"),
                           key=lambda r: r["window_start"])
        seq = src_rows[10:15]
        p_pure = pure.predict_proba(seq)

        model = lstm.LSTM(len(lstm.FEATURES), out["hidden"], len(out["classes"]), seed=0)
        model.W, model.b = np.array(out["weights"]), np.array(out["bias"])
        model.Wy, model.by = np.array(out["out_weights"]), np.array(out["out_bias"])
        X_raw = lstm._log_transform(np.array([[[w[f] for f in lstm.FEATURES] for w in seq]], dtype=float))
        X = (X_raw - np.array(out["mean"])) / np.array(out["std"])
        logits, _, _ = model.forward(X)
        want = dict(zip(ds.CLASSES, lstm._softmax(logits)[0].tolist()))

        for cls_name in ds.CLASSES:
            self.assertAlmostEqual(p_pure[cls_name], want[cls_name], places=6)

    def test_wrong_sequence_length_is_rejected(self):
        from lstm_model import LstmModel

        out = lstm.export(self.rows, seed=0, hidden=4)
        pure = LstmModel(out["features"], out["log_features"], out["mean"], out["std"], out["classes"],
                          out["hidden"], out["seq_len"], out["weights"], out["bias"],
                          out["out_weights"], out["out_bias"])
        src_rows = [r for r in self.rows if r["src_ip"] == "172.16.0.1" and r["split"] == "test"][:3]
        with self.assertRaises(ValueError):
            pure.predict_proba(src_rows)


if __name__ == "__main__":
    unittest.main()
