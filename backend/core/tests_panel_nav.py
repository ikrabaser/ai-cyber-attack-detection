"""Panel üst çubuğu ve sekme düzeni.

Sekmeler 13'ten 8'e indi: Senaryolar, Zeek log ve Saldırı tekrarı "Araçlar" altında birleşti,
MITRE ATT&CK Analizler sayfasının altına taşındı, Kaynak ayrıntısı sekme olmaktan çıkıp IP'ye
tıklayınca açılan bir sayfa oldu, "Tüm kayıtlar" kaldırıldı. Bu testler şablonun bu düzeni
taşıdığını ve kaldırılan sekmelerin geri gelmediğini denetler; davranışın kendisi (hangi
kartın görüneceği) panel.html içindeki socShow() fonksiyonunda.
"""

import re

from django.test import TestCase

from .testing import make_operator


class PanelNavigationTests(TestCase):
    def setUp(self):
        self.client.force_login(make_operator("nav"))
        self.body = self.client.get("/panel/").content.decode()

    def test_main_nav_has_eight_tabs_in_order(self):
        tabs = re.findall(r'data-soc-tab="([a-z]+)"', self.body)
        self.assertEqual(
            tabs,
            ["overview", "events", "incidents", "actions", "analytics", "ml", "assets", "tools"],
        )

    def test_removed_tabs_are_not_in_the_nav(self):
        for gone in ("all", "sources", "attck", "replay", "loganalyzer", "scenario"):
            self.assertNotIn(f'data-soc-tab="{gone}"', self.body)
        self.assertNotIn("Tüm kayıtlar", self.body)

    def test_tools_subnav_lists_the_three_tools(self):
        self.assertEqual(
            re.findall(r'data-soc-tool="([a-z]+)"', self.body), ["scenario", "loganalyzer", "replay"]
        )
        self.assertIn('id="soc-tools-nav"', self.body)

    def test_cards_of_moved_tabs_are_still_on_the_page(self):
        for card in ("attck-card", "replay-card", "loganalyzer-card", "scenario-card", "source-card"):
            self.assertIn(f'id="{card}"', self.body)

    def test_source_detail_closes_with_a_back_button(self):
        self.assertRegex(self.body, r'id="source-close">Geri</button>')

    def test_top_bar_shows_brand_and_keeps_controls(self):
        self.assertIn('<h1 class="soc-brand">CyberGuard</h1>', self.body)
        for needed in ('id="conn"', 'id="soc-mode-open"', 'id="soc-theme-select"', 'href="/account/security/"', "soc-logout"):
            self.assertIn(needed, self.body)

    def test_new_tab_labels_are_translated(self):
        self.client.post("/i18n/setlang/", {"language": "en", "next": "/panel/"})
        body = self.client.get("/panel/").content.decode()
        for label in (">Assets<", ">Tools<", ">Scenarios<", ">Zeek log<", ">Attack replay<", 'id="source-close">Back<'):
            self.assertIn(label, body)

    def test_wide_tables_use_full_width_sections(self):
        # Olaylar, Incident'ler ve Eylemler tabloları solda boş bir sütun bırakmadan tam genişlikte.
        self.assertEqual(self.body.count('<section class="card wide"'), 3)
        self.assertIn('<section class="card wide" id="inc-card"', self.body)
