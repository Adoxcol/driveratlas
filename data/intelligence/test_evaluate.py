import unittest

from evaluate import summarize


class EvaluationTests(unittest.TestCase):
    def test_reviewed_holdout_only_and_abstentions(self):
        profile = {"vendor_id": "1002", "device_id": "744C", "subsys_id": "05061043", "hardware_revision": "C8", "os_build": "26300"}
        prediction = {"provider": "Amd", "driver_version": "32.0.1.2", "hardware_profile": profile, "recorded_at": "2026-01-01T00:00:00Z"}
        outcomes = {"provider": "Amd", "driver_version": "32.0.1.2", "observed_at": "2026-02-01T00:00:00Z",
                    "hardware_profile": profile, "verified": True, "review_reference": "review record", "outcome": "WorkingNormally"}
        predictions = [dict(prediction, case_id="a", contributor_id="x", stability_score=80),
                       dict(prediction, case_id="b", contributor_id="y", stability_score=None)]
        result = summarize(predictions, [dict(outcomes, case_id="a", contributor_id="x"),
                                         dict(outcomes, case_id="a", contributor_id="x"),
                                         dict(outcomes, case_id="b", contributor_id="y"),
                                         dict(outcomes, case_id="b", contributor_id="z", verified=False)])
        self.assertEqual(result["scored"], 1)
        self.assertEqual(result["abstentions"], 1)
        self.assertEqual(result["unmatched_or_excluded"], 2)
        self.assertEqual(result["brier_score"], 0.04)
        self.assertEqual(result["score_coverage"], 0.5)
        mismatch = dict(outcomes, case_id="a", contributor_id="x", hardware_profile=dict(profile, hardware_revision="CC"))
        self.assertEqual(summarize(predictions, [mismatch])["scored"], 0)

    def test_empty_evaluation_never_reports_success(self):
        self.assertIsNone(summarize([], [])["brier_score"])
        self.assertIsNone(summarize([], [])["score_coverage"])


if __name__ == "__main__":
    unittest.main()
