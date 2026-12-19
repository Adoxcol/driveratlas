import unittest

from community_monitor import forum_url_allowed, issue_candidate
from review import validate_report


class CommunityTests(unittest.TestCase):
    def test_forum_links_are_scoped_to_vendor_topics(self):
        self.assertTrue(forum_url_allowed("https://forums.developer.nvidia.com/t/example/123"))
        self.assertFalse(forum_url_allowed("https://forums.developer.nvidia.com.evil.example/t/example/123"))
        self.assertFalse(forum_url_allowed("https://forums.developer.nvidia.com/login"))

    def test_issue_collection_drops_identity_and_raw_body(self):
        issue = {"html_url": "https://github.com/obsproject/obs-studio/issues/1", "title": "Windows OBS crash",
                 "body": "NVIDIA driver version 610.62 on Windows 11; contact private@example.com",
                 "user": {"login": "private-user"}, "created_at": "2026-01-01"}
        draft = issue_candidate(issue, "obsproject/obs-studio")
        self.assertEqual(draft["driver_version_hints"], ["610.62"])
        self.assertEqual(draft["source_kind"], "ForumReport")
        self.assertNotIn("private", str(draft))
        self.assertIsNone(issue_candidate(dict(issue, pull_request={}), "obsproject/obs-studio"))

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
