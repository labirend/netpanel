"""NetPanel — arayüz (INDEX_HTML) testleri."""
import re
import unittest

import netpanel as np


class TestFrontend(unittest.TestCase):
    html = np.INDEX_HTML

    def test_required_sections(self):
        for marker in ('id="daily"', 'id="live"', 'id="ports"',
                       'id="system"', 'id="shutdown"', 'id="hours"',
                       'id="apps"', 'id="portlist"', 'id="appdaily"'):
            self.assertIn(marker, self.html, "eksik bölüm: %s" % marker)

    def test_daily_has_app_breakdown(self):
        self.assertIn("BUGÜN UYGULAMA BAZLI", self.html)
        self.assertIn("/api/app_daily", self.html)

    def test_chevron_rules_scoped(self):
        # kart açıkken alt bölüm okları dönmemeli (her ok kendi durumunu gösterir)
        self.assertIn(".card.open > .card-head .chev", self.html)
        self.assertNotIn(".card.open .chev{", self.html)

    def test_app_breakdown_comes_first(self):
        # uygulama bazlı liste saatlik ve günlük listelerden ÖNCE gelmeli
        self.assertLess(self.html.index('id="appdaily"'),
                        self.html.index('id="hours"'))
        self.assertLess(self.html.index('id="hours"'),
                        self.html.index('id="days"'))

    def test_secondary_lists_collapsible(self):
        # saatlik ve son 7 gün bölümleri varsayılan kapalı (subsec) olmalı
        self.assertIn('class="subsec"', self.html)
        self.assertIn('id="sub-hours"', self.html)
        self.assertIn('id="sub-days"', self.html)
        self.assertNotIn('class="subsec open"', self.html)

    def test_no_external_urls(self):
        """Sayfa hiçbir dış kaynağa başvurmamalı (dış istek = 0)."""
        urls = re.findall(r"(?:https?:)?//[^\s\"')<>]+", self.html)
        for u in urls:
            self.assertTrue(
                u.startswith(("http://127.0.0.1", "http://localhost",
                              "//127.0.0.1", "//localhost")),
                "dış URL bulundu: %s" % u)

    def test_no_external_resources(self):
        for tag in ("src=", "href=", "@import", "url("):
            if tag in self.html:
                # yalnızca veri: veya göreli yollar izinli
                for m in re.findall(re.escape(tag) + r"[^\s\"')>]*", self.html):
                    self.assertTrue(
                        any(x in m for x in ("'/api/", '"/api/', "data:",
                                             "href='#'", 'href="#')),
                        "dış kaynak referansı: %s" % m)

    def test_api_calls_are_relative(self):
        self.assertIn("/api/summary", self.html)
        self.assertIn("/api/apps", self.html)
        self.assertIn("/api/shutdown", self.html)
        self.assertNotIn("fetch(\"http", self.html)
        self.assertNotIn("fetch('http", self.html)

    def test_matrix_canvas_present(self):
        self.assertIn("<canvas", self.html)

    def test_turkish_labels(self):
        for label in ("GÜNLÜK", "ANLIK", "PORT", "SİSTEM", "KAPAT",
                      "GÜVENLİ YEREL"):
            self.assertIn(label, self.html)

    def test_glitch_title(self):
        self.assertIn("NetPanel", self.html)
        self.assertIn("glitch", self.html.lower())

    def test_i18n_covers_every_ui_key(self):
        """Her data-i18n anahtarı hem TR hem EN sözlüğünde bulunmalı."""
        keys = set(re.findall(r'data-i18n(?:-html)?="([^"]+)"', self.html))
        self.assertTrue(keys)
        en_start = self.html.index("en:{")
        tr_start = self.html.index("tr:{")
        end = self.html.index("};", tr_start)
        en = self.html[en_start:tr_start]
        tr = self.html[tr_start:end]
        for key in keys:
            pattern = r'[\s,{]' + re.escape(key) + r':'
            self.assertRegex(en, pattern, "EN eksik: %s" % key)
            self.assertRegex(tr, pattern, "TR eksik: %s" % key)

    def test_language_detection_and_persistence(self):
        self.assertIn("navigator.language", self.html)
        self.assertIn('localStorage.setItem("netpanel.lang"', self.html)
        self.assertIn('localStorage.getItem("netpanel.lang"', self.html)
        self.assertIn('data-lang="tr"', self.html)
        self.assertIn('data-lang="en"', self.html)


if __name__ == "__main__":
    unittest.main(verbosity=2)
