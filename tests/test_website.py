"""Static GitHub Pages checks: local assets, anchors, navigation, and honest release status."""
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit, unquote
import unittest

ROOT = Path(__file__).resolve().parents[1] / "website"


class Document(HTMLParser):
    def __init__(self, path):
        super().__init__(convert_charrefs=True)
        self.path, self.ids, self.links = path, set(), []
        self.duplicate_ids = []
        self.h1 = 0
        self.nav_current = 0
        self.feed(path.read_text(encoding="utf-8"))

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if tag == "h1":
            self.h1 += 1
        if values.get("aria-current") == "page":
            self.nav_current += 1
        if "id" in values:
            if values["id"] in self.ids:
                self.duplicate_ids.append(values["id"])
            self.ids.add(values["id"])
        for attribute in ("href", "src"):
            if attribute in values:
                self.links.append(values[attribute])


class WebsiteTest(unittest.TestCase):
    def test_navigation_and_internal_links(self):
        documents = {p: Document(p) for p in ROOT.glob("*.html")}
        self.assertEqual(len(documents), 7)
        for path, doc in documents.items():
            self.assertEqual(doc.h1, 1, path)
            self.assertEqual(doc.nav_current, 1, path)
            self.assertFalse(doc.duplicate_ids, path)
            self.assertIn("main", doc.ids)
            for href in doc.links:
                parts = urlsplit(href)
                if parts.scheme:
                    self.assertEqual(parts.scheme, "https", href)
                    continue
                self.assertFalse(parts.netloc)
                target = (path.parent / unquote(parts.path)).resolve() if parts.path else path
                self.assertTrue(target.is_relative_to(ROOT))
                self.assertTrue(target.is_file(), (path, href))
                if parts.fragment and target in documents:
                    self.assertIn(parts.fragment, documents[target].ids, (path, href))

    def test_branding_homepage(self):
        html = (ROOT / "index.html").read_text()
        self.assertIn("Java, built", html)
        self.assertIn("assets/runtime-infrastructure.webp", html)
        self.assertNotIn("MASTER_TASK_TRACKER", html)
        self.assertIn("products.html", html)
        self.assertIn("editions.html", html)

    def test_download_matrix_and_qualification(self):
        html = (ROOT / "downloads.html").read_text()
        for major, port in ((8, 18088), (11, 18011), (17, 18017), (21, 18021), (25, 18025)):
            self.assertIn(f"JDK {major}</strong>", html)
            self.assertIn(str(port), html)
        self.assertIn("No production-qualified release yet", html)
        self.assertIn("GitHub Releases", html)
        self.assertEqual(html.count("Windows MSI / EXE preview"), 5)
        self.assertIn("actions/workflows/windows-bundled-dev.yml", html)
        self.assertIn("actions/workflows/linux-bundled-dev.yml", html)
        self.assertIn('id="windows-install"', (ROOT / "docs.html").read_text())


if __name__ == "__main__":
    unittest.main()
