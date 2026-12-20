import unittest

from community_monitor import forum_url_allowed, issue_candidate
from review import validate_report
from community_extract import extract_hints


class CommunityTests(unittest.TestCase):
    def test_forum_links_are_scoped_to_vendor_topics(self):
        self.assertTrue(forum_url_allowed("https://forums.developer.nvidia.com/t/example/123"))
        self.assertFalse(forum_url_allowed("https://forums.developer.nvidia.com.evil.example/t/example/123"))
        self.assertFalse(forum_url_allowed("https://forums.developer.nvidia.com/login"))
        self.assertTrue(forum_url_allowed("https://community.intel.com/t/example/123", "https://community.intel.com/latest.rss"))
        self.assertFalse(forum_url_allowed("https://community.intel.com/t/example/123", "https://forums.developer.nvidia.com/tag/windows.rss"))
        self.assertTrue(forum_url_allowed("https://learn.microsoft.com/en-us/answers/questions/123/graphics-driver"))
        self.assertFalse(forum_url_allowed("https://learn.microsoft.com/en-us/windows/driver-docs"))

    def test_issue_collection_drops_identity_and_raw_body(self):
        issue = {"html_url": "https://github.com/obsproject/obs-studio/issues/1", "title": "Windows OBS crash",
                 "body": "NVIDIA driver version 610.62 on Windows 11; contact private@example.com",
                 "user": {"login": "private-user"}, "created_at": "2026-01-01"}
        draft = issue_candidate(issue, "obsproject/obs-studio")
        self.assertEqual(draft["driver_version_hints"], ["610.62"])
        self.assertEqual(draft["source_kind"], "ForumReport")
        self.assertNotIn("private", str(draft))
        self.assertIsNone(issue_candidate(dict(issue, pull_request={}), "obsproject/obs-studio"))

    def test_structured_extraction_keeps_uncertainty(self):
        hints = extract_hints("Vulkan device lost", "Windows 11 build 26300, Radeon RX 7900 XTX, GPU Driver Version\n\n32.0.32031.5009; tried rollback but it failed")
        self.assertEqual(hints["hardware_model_hints"], {"Amd": ["RADEON RX 7900 XTX"]})
        self.assertEqual(hints["installed_version_hints"], ["32.0.32031.5009"])
        self.assertEqual(hints["os_build_hints"], ["26300"])
        self.assertIn("DeviceLost", hints["symptom_hints"])
        self.assertIn("Rollback", hints["workaround_mentions"])
        self.assertNotIn("failed", str(hints))

    def test_review_preserves_unverified_source_class(self):
        draft = {"id": "candidate", "provider": "Nvidia", "provider_hints": ["Nvidia"], "section": "community",
                 "source_kind": "ForumReport", "repository": "obsproject/obs-studio", "url": "https://github.com/obsproject/obs-studio/issues/1"}
        report = {"provider": "Nvidia", "source_kind": "ForumReport", "source_url": draft["url"],
                  "driver_version": "610.62", "summary": "User reports a capture issue", "hardware_model": "RTX 5070 Ti",
                  "configuration": "OBS hardware encoding", "resolved": False, "severity": "Low", "category": "Other",
                  "published_on": "2026-01-01", "reproduced": True, "cvss_score": 9.0}
        approved = validate_report(draft, report)
        self.assertFalse(approved["reproduced"])
        self.assertIsNone(approved["cvss_score"])
        with self.assertRaises(ValueError):
            validate_report(draft, dict(report, source_kind="OfficialErrata"))


if __name__ == "__main__":
    unittest.main()
