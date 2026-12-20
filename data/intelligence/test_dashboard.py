import tempfile
import unittest
from pathlib import Path

from dashboard import candidate_page, dashboard
from monitor import save_json


class DashboardTests(unittest.TestCase):
    def test_queue_escapes_source_text_and_contains_review_form(self):
        with tempfile.TemporaryDirectory() as folder:
            work = Path(folder)
            draft = {"id": "abc", "provider": "Nvidia", "source_kind": "ForumReport", "section": "community",
                     "excerpt": "<script>alert(1)</script>", "url": "https://github.com/test/test/issues/1", "repository": "test/test"}
            save_json(work / "test" / ("a" * 64 + ".json"), {"drafts": [draft]})
            queue = dashboard(work, {})
            self.assertIn("1 matching candidates", queue)
            self.assertNotIn("<script>", queue)
            self.assertIn("&lt;script&gt;", queue)
            details = candidate_page(work, "abc", "test-token")
            self.assertIn("test-token", details)
            self.assertIn("Approve for export", details)
            self.assertIn("0 matching candidates", dashboard(work, {"status": ["approved"]}))
