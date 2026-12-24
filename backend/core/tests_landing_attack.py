"""Tanıtım sayfasındaki "Gerçek bir saldırı" bölümü.

Bölümün sayıları 24 Aralık 2026 lab kayıtlarından (lab/data/runs.jsonl, ssh.log, conn.log) elle
alındı; bu testler sayfanın o verileri taşıdığını ve animasyonsuz da okunabildiğini denetler.
"""

import re

from django.test import TestCase, override_settings


@override_settings(SITE_LANDING_ENABLED=True)
class RealAttackSectionTests(TestCase):
    def setUp(self):
        self.body = self.client.get("/").content.decode()

    def test_section_is_on_the_landing_page(self):
        self.assertIn('id="real-attack"', self.body)
        self.assertIn("Gerçek bir saldırı", self.body)

    def test_every_connection_from_conn_log_is_drawn_on_both_axes(self):
        # 45 bağlantı: 1 tarama (önce), 9 yanıtlı SSH, 34 yanıtsız, 1 tarama (geri alındıktan sonra)
        for axis in ("ra-axis-wide", "ra-axis-narrow"):
            svg = self.body[self.body.index(f"ra-axis {axis}"):]
            svg = svg[: svg.index("</svg>")]
            self.assertEqual(svg.count('class="ra-c ok"'), 11, axis)
            self.assertEqual(svg.count('class="ra-c no"'), 34, axis)

    def test_steps_are_a_plain_ordered_list(self):
        # Animasyon kapalıyken (hareket azaltma, JS yok) adımların hepsi metin olarak okunur.
        steps = re.findall(r'<li data-t="([-0-9.]+)">', self.body)
        self.assertEqual(steps, ["-44", "0", "0.6", "48.4", "70.4", "98", "154", "236.8"])

    def test_section_can_be_played_and_scrubbed(self):
        # Sayfa kaydırmaya bağlı değil: oynat/duraklat düğmesi, zaman kaydırıcısı ve adım düğmeleri var.
        self.assertIn('id="ra-play"', self.body)
        self.assertIn('id="ra-range" min="-55" max="250"', self.body)
        self.assertEqual(self.body.count('class="ra-step"'), 8)
        self.assertNotIn("ra-track", self.body)

    def test_english_copy(self):
        self.client.post("/i18n/setlang/", {"language": "en", "next": "/"})
        body = self.client.get("/").content.decode()
        self.assertIn("A real attack", body)
        self.assertIn("No reply", body)


@override_settings(SITE_LANDING_ENABLED=True)
class LaptopLidTests(TestCase):
    def test_lid_opens_on_scroll_and_respects_reduced_motion(self):
        body = self.client.get("/").content.decode()
        # Kapak efekti yalnızca JS ile ve hareket azaltma kapalıyken eklenir; JS yoksa dizüstü açık durur.
        self.assertIn('product.classList.add("lid-anim")', body)
        self.assertIn("if (!still.matches) {", body)
        self.assertNotIn('class="product product-wide lid-anim"', body)


@override_settings(SITE_LANDING_ENABLED=True)
class TourImagesTests(TestCase):
    def test_tour_images_carry_a_content_version(self):
        # Görseller tarayıcıda 7 gün önbellekte kalır; adresteki sürüm, görsel değişince eskisinin
        # gösterilmesini önler.
        from core.site_pages import asset_version

        body = self.client.get("/").content.decode()
        version = asset_version()
        self.assertRegex(version, r"^[0-9a-f]{8}$")
        # 6 tur görseli (3 görünüm × 2 tema) ve 10 karo görseli (5 karo × 2 tema), hepsi sürümlü.
        self.assertEqual(len(re.findall(rf"/site/panel-[a-z]+-tr-(?:dark|light)\.webp\?v={version}", body)), 6)
        self.assertEqual(len(re.findall(rf"/site/tile-[a-z]+-tr-(?:dark|light)\.webp\?v={version}", body)), 10)

    def test_magnifier_is_a_real_button(self):
        body = self.client.get("/").content.decode()
        self.assertIn('id="loupe-toggle" aria-pressed="false"', body)
        self.assertIn('id="loupe" aria-hidden="true" hidden', body)


@override_settings(SITE_LANDING_ENABLED=True)
class PlatformTilesTests(TestCase):
    def test_five_picture_tiles_with_images_for_both_themes(self):
        body = self.client.get("/").content.decode()
        self.assertEqual(body.count('<article class="ptile '), 5)
        for tile in ("map", "approve", "twin", "model", "attck"):
            self.assertIn(f"/site/tile-{tile}-tr-dark.webp?v=", body)
            self.assertIn(f"/site/tile-{tile}-tr-light.webp?v=", body)
        # Eski karolardaki CyberGuard ve tehdit istihbaratı küçük karolarda duruyor.
        self.assertIn("Panel verisini bilen güvenlik asistanı.", body)
        self.assertIn("Bilinen kötüleri tanır.", body)

    def test_tile_images_are_served(self):
        for lang in ("tr", "en"):
            for theme in ("light", "dark"):
                resp = self.client.get(f"/site/tile-twin-{lang}-{theme}.webp")
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(resp["Content-Type"], "image/webp")


class TwinGraphLabelTests(TestCase):
    def test_ip_is_a_second_line_under_the_name(self):
        # IP eskiden dairenin içindeydi ve genel CSS yüzünden taşıyordu.
        html = open("core/templates/core/panel.html", encoding="utf-8").read()
        self.assertIn(".sl-node text.ip {", html)
        self.assertNotIn("'font-size': '9'", html)


@override_settings(SITE_LANDING_ENABLED=True)
class ResultsRowTests(TestCase):
    """Sonuçlar satırındaki sayılar elle yazıldı; burada core/ml_report.json ile tutarlı mı diye bakılır.
    Model yeniden eğitilip rapor değişirse bu test kırılır ve sayfadaki sayıların güncellenmesi gerekir."""

    def setUp(self):
        import json
        from pathlib import Path

        self.report = json.loads((Path(__file__).resolve().parent / "ml_report.json").read_text())
        self.body = self.client.get("/").content.decode()

    def test_model_numbers_match_the_report(self):
        rules, xgb = self.report["rules"], self.report["xgb"]
        self.assertIn(f"{rules['macro_f1']:.3f}".replace(".", ","), self.body)
        self.assertIn(f"XGBoost {xgb['macro_f1']:.3f}".replace(".", ","), self.body)
        self.assertIn(f"%{rules['fpr'] * 100:.2f}".replace(".", ","), self.body)
        row = next(r for r in self.report["label_noise"]["rows"] if r["method"] == "kurallar" and r["evaluation"] == "tüm test")
        self.assertIn(f"{row['normals']:,}".replace(",", ".") + f" normal pencerede {row['false_alarms']}", self.body)

    def test_lab_numbers_match_the_report(self):
        method = next(m for m in self.report["lab"]["methods"] if m["name"] == "Kurallar (ssh.log ile)")
        caught = method["hits"]["port_scan"][0] + method["hits"]["brute_force"][0]
        total = method["hits"]["port_scan"][1] + method["hits"]["brute_force"][1]
        self.assertIn(f"{caught}/{total}", self.body)

    def test_hero_network_is_decorative(self):
        self.assertIn('<canvas class="intro-net" id="intro-net" aria-hidden="true"></canvas>', self.body)
