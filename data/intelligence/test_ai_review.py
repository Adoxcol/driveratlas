import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ai_review import FIELDS, fingerprint, make_proposal, queue_review, result_for, run_batch, technical_context
from dashboard import candidate_page
from monitor import save_json
from review import decisions

DRAFT = {"id": "abcdef", "provider": "Intel", "provider_hints": ["Intel"], "source_kind": "ForumReport", "section": "community",
         "excerpt": "Intel Arc B580 driver crash", "url": "https://github.com/test/test/issues/1", "repository": "test/test"}
SOURCE = "Windows 11, Intel Arc B580, driver 32.0.101.9261, Vulkan crash"
RESULT = dict.fromkeys(FIELDS, "") | {"recommendation": "recommend_review", "reason": "Specific user-reported driver and model",
    "provider": "Intel", "driver_version": "32.0.101.9261", "hardware_model": "Intel Arc B580", "configuration": "Vulkan",
    "os_family": "Windows11", "summary": "User reports Vulkan crash.", "category": "GamingCrash", "severity": "Medium"}


class AIReviewTests(unittest.TestCase):
    def test_extraction_checks_exact_version_and_model(self):
        proposal = make_proposal(DRAFT, SOURCE, "2026-01-01", RESULT)
        self.assertEqual(proposal["recommendation"], "recommend_review")
        self.assertEqual(proposal["proposed_report"]["source_kind"], "ForumReport")
        self.assertFalse(proposal["proposed_report"]["reproduced"])
        self.assertIsNone(make_proposal(DRAFT, SOURCE, "2026-01-01", dict(RESULT, driver_version="32.0.101.9260"))["proposed_report"])
        self.assertIsNone(make_proposal(DRAFT, SOURCE, "2026-01-01", dict(RESULT, hardware_model="Arc A770"))["proposed_report"])

    def test_redaction_keeps_driver_version(self):
        excerpt = technical_context(SOURCE + " contact private@example.com https://private.example 192.168.1.2\n```log\nsecret\n```")
        self.assertIn("32.0.101.9261", excerpt)
        self.assertNotIn("private", excerpt)
        self.assertNotIn("192.168.1.2", excerpt)
        self.assertNotIn("secret", excerpt)

    def test_batch_stores_proposal_separately_and_prefills_dashboard(self):
        with tempfile.TemporaryDirectory() as folder:
            work = Path(folder)
            save_json(work / "source" / ("a" * 64 + ".json"), {"drafts": [DRAFT]})
            queue_review(work, DRAFT)
            with patch("ai_review.fetch_source", return_value=(SOURCE, "2026-01-01")), patch("ai_review.ask_gemini", return_value=RESULT) as gemini, patch("ai_review.time.sleep"):
                run_batch(work, "fake-test-key", "test-model", 1)
                run_batch(work, "fake-test-key", "test-model", 1)
            self.assertEqual(gemini.call_count, 1)
            self.assertEqual(decisions(work), {})
            saved = result_for(work, DRAFT)
            self.assertEqual(saved["draft_sha256"], fingerprint(DRAFT))
            self.assertEqual(saved["proposed_report"]["driver_version"], "32.0.101.9261")
            self.assertIsNone(result_for(work, dict(DRAFT, excerpt="updated")))
            self.assertIn("AI review", candidate_page(work, DRAFT["id"], "csrf"))
            self.assertIn("User reports Vulkan crash.", candidate_page(work, DRAFT["id"], "csrf"))
            self.assertFalse((work / "ai-queue" / "abcdef.json").exists())

    def test_budget_persists_before_provider_call(self):
        with tempfile.TemporaryDirectory() as folder:
            work = Path(folder)
            save_json(work / "source" / ("a" * 64 + ".json"), {"drafts": [DRAFT]})
            from datetime import datetime, timezone
            save_json(work / "ai-reviews" / "daily-budget.json", {"day": datetime.now(timezone.utc).date().isoformat(), "requests": 20})
            with patch("ai_review.fetch_source", return_value=(SOURCE, "2026-01-01")), patch("ai_review.ask_gemini") as gemini:
                run_batch(work, "fake-test-key", "test-model", 1)
            gemini.assert_not_called()
