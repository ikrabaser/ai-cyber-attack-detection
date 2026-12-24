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

    def test_main_nav_has_nine_tabs_in_order(self):
        tabs = re.findall(r'data-soc-tab="([a-z]+)"', self.body)
        self.assertEqual(
            tabs,
            ["overview", "events", "incidents", "actions", "analytics", "ml", "ai", "assets", "tools"],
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
        self.assertIn('<h1 class="soc-brand"><span class="cg-logo">', self.body)
        self.assertIn('<span class="cg-sr">CyberGuard</span>', self.body)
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

    def test_theme_is_a_text_menu_not_a_native_select(self):
        # Görünen denetim düz yazılı bir düğme ve üç seçenekli bir menü; eski <select> yalnızca
        # ekran dışında, durumu tutmak için kalıyor.
        self.assertIn('id="soc-theme-btn" aria-haspopup="menu"', self.body)
        self.assertEqual(
            re.findall(r'data-theme-choice="([a-z]+)"', self.body), ["system", "dark", "light"]
        )
        self.assertIn('id="soc-theme-select" class="soc-sr" tabindex="-1" aria-hidden="true"', self.body)

    def test_back_to_top_button_on_panel(self):
        self.assertIn('id="soc-top" class="soc-top" aria-label="Başa dön"', self.body)


class SiteBackToTopTests(TestCase):
    def test_back_to_top_button_on_site_pages(self):
        body = self.client.get("/login/").content.decode()
        self.assertIn('id="to-top" aria-label="Başa dön"', body)


class PanelHeadlineAndScenarioTests(TestCase):
    def setUp(self):
        self.client.force_login(make_operator("nav2"))

    def test_scenario_cards_container_and_hidden_select(self):
        body = self.client.get("/panel/").content.decode()
        self.assertIn('id="wf-cards" role="radiogroup"', body)
        # Asıl değer hâlâ select'te (kartlar onu değiştirir); select ekran dışında tutulur.
        self.assertIn('<select id="wf-scenario">', body)
        self.assertIn("function wfBuildScenarioCards()", body)

    def test_overview_headline_is_computed_and_translated(self):
        body = self.client.get("/panel/").content.decode()
        self.assertIn("function socOverviewHeadline()", body)
        self.client.post("/i18n/setlang/", {"language": "en", "next": "/panel/"})
        catalog = self.client.get("/jsi18n/").content.decode()
        self.assertIn("proposals await your decision.", catalog)
        self.assertIn("Last event %(ago)s", catalog)
