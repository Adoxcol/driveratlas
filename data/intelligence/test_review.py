import tempfile
import unittest
from pathlib import Path

from review import decisions, record_decision, validate_report


class ReviewTests(unittest.TestCase):
    def setUp(self):
        self.draft = {"id": "abc", "provider": "Amd", "url": "https://amd.com/notes", "section": "open"}
        self.report = {"provider": "Amd", "source_url": "https://amd.com/notes", "source_kind": "OfficialErrata",
                       "driver_version": "32.0.10.1", "resolved": False, "summary": "Example crash",
                       "severity": "Medium", "category": "GamingCrash", "published_on": "2020-01-01",
                       "hardware_vendor_id": "1002", "hardware_device_id": "744C"}

    def test_requires_version_hardware_and_original_source(self):
        for field, value in [("driver_version", "26.1.1"), ("hardware_device_id", ""),
                             ("source_url", "https://amd.com/other"), ("resolved", True)]:
            with self.assertRaises(ValueError):
                validate_report(self.draft, dict(self.report, **{field: value}))

    def test_decisions_are_audited_and_approval_is_structured(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            record_decision(work, self.draft, "approved", "Checked vendor INF and signed package", self.report)
            item = decisions(work)["abc"]
            self.assertEqual(item["report"]["id"], "curated-abc")
            self.assertFalse(item["report"]["reproduced"])
            with self.assertRaises(ValueError):
                record_decision(work, self.draft, "rejected", "duplicate")


if __name__ == "__main__":
    unittest.main()
