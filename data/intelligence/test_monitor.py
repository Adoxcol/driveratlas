import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from monitor import allowed, candidates, monitor, parse_document


class MonitorTests(unittest.TestCase):
    def test_parse_only_advisory_sections(self):
        lines, _ = parse_document(b"<h2>Known Issues</h2><li>Game may crash while loading.</li>"
                                  b"<h2>Fixed Issues</h2><li>Display flicker when waking.</li>"
                                  b"<h2>Legal Notices</h2><p>No guarantee against crashes.</p>")
        drafts = candidates(lines, "Amd", "https://www.amd.com/example")
        self.assertEqual([item["section"] for item in drafts], ["open", "fixed"])
        self.assertEqual(drafts, candidates(lines, "Amd", "https://www.amd.com/example"))

    def test_vendor_domains(self):
        self.assertTrue(allowed("https://drivers.amd.com/example", "Amd"))
        for url in ("https://amd.com.evil.example/file", "http://amd.com/file", "https://fake@amd.com/file"):
            self.assertFalse(allowed(url, "Amd"))

    def test_nvidia_ignores_unrelated_numbered_sections(self):
        lines = ["2.1 Known Issues with a compiler", "This old driver may crash.",
                 "3.1 Fixed Issues in Version 621.47", "A game may crash on start.",
                 "3.2 Open Issues in Version 621.47", "Video playback may fail.",
                 "3.3 Issues Not Caused by NVIDIA Drivers", "Another application may fail."]
        result = candidates(lines, "Nvidia", "https://nvidia.com/notes.pdf")
        self.assertEqual([item["section"] for item in result], ["fixed", "open"])

    def test_same_document_is_not_duplicated(self):
        source = {"id": "amd", "provider": "Amd", "url": "https://amd.com/notes"}
        html = b"<h2>Known Issues</h2><li>Game may crash while loading.</li>"
        with tempfile.TemporaryDirectory() as tmp, patch("monitor.fetch", return_value=(html, source["url"])):
            self.assertEqual(monitor(source, Path(tmp)), "1 candidate excerpts")
            self.assertEqual(monitor(source, Path(tmp)), "unchanged")
            self.assertEqual(len(list((Path(tmp) / "amd").glob("*.json"))), 2)


if __name__ == "__main__":
    unittest.main()
