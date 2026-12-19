"""Evaluate archived stability predictions against later, independently reviewed outcomes."""
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path


def load_records(path):
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def timestamp(value):
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if result.tzinfo is None:
        raise ValueError("Timestamps must include a timezone")
    return result


def profile_identity(profile):
    if not isinstance(profile, dict) or not all(profile.get(field) for field in ("vendor_id", "device_id", "os_build")):
        return None
    return tuple(str(profile.get(field) or "").upper() for field in (
        "vendor_id", "device_id", "subsys_id", "hardware_revision", "os_build",
    ))


def summarize(predictions, outcomes):
    indexed = {}
    for prediction in predictions:
        identifier = prediction["case_id"]
        if identifier in indexed:
            raise ValueError("Duplicate prediction ID")
        indexed[identifier] = prediction
    counts = {"predictions": len(predictions), "reviewed_outcomes": 0, "unmatched_or_excluded": 0,
              "abstentions": 0, "scored": 0}
    samples = []
    seen = set()
    for outcome in outcomes:
        prediction = indexed.get(outcome.get("case_id"))
        profile = profile_identity(outcome.get("hardware_profile"))
        identity = (outcome.get("contributor_id"), outcome.get("provider"), outcome.get("driver_version"), profile)
        label = outcome.get("outcome")
        if (not prediction or not outcome.get("verified") is True or not outcome.get("review_reference")
                or not identity[0] or identity[0] != prediction.get("contributor_id") or identity in seen
                or identity[1:3] != (prediction["provider"], prediction["driver_version"])
                or profile is None or profile != profile_identity(prediction.get("hardware_profile"))
                or label not in {"WorkingNormally", "ConfirmedDriverProblem"}
                or timestamp(outcome["observed_at"]) <= timestamp(prediction["recorded_at"])):
            counts["unmatched_or_excluded"] += 1
            continue
        seen.add(identity)
        counts["reviewed_outcomes"] += 1
        score = prediction.get("stability_score")
        if score is None:
            counts["abstentions"] += 1
            continue
        if type(score) is not int or not 0 <= score <= 100:
            raise ValueError("Stability score must be an integer in 0–100 or null")
        counts["scored"] += 1
        samples.append((score / 100, int(label == "WorkingNormally")))

    bins = []
    for start in range(0, 100, 20):
        group = [(score, actual) for score, actual in samples if start <= score * 100 < start + 20 or (start == 80 and score == 1)]
        if group:
            bins.append({"range": f"{start}–{start+20}", "count": len(group),
                         "mean_score": round(sum(score for score, _ in group) / len(group), 4),
                         "working_fraction": round(sum(actual for _, actual in group) / len(group), 4)})
    return {**counts, "score_coverage": round(counts["scored"] / counts["reviewed_outcomes"], 4) if counts["reviewed_outcomes"] else None,
            "brier_score": round(sum((score - actual)**2 for score, actual in samples) / len(samples), 4) if samples else None,
            "calibration_bins": bins}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    capture = sub.add_parser("capture", help="Archive a prediction before observing the outcome")
    capture.add_argument("--case-id", required=True)
    capture.add_argument("--contributor-id", required=True)
    capture.add_argument("--assessment", required=True, type=Path)
    capture.add_argument("--query", required=True, type=Path, help="The exact reputation query used for this assessment")
    capture.add_argument("--predictions", required=True, type=Path)
    evaluate = sub.add_parser("evaluate", help="Evaluate held-out reviewed outcomes")
    evaluate.add_argument("--predictions", required=True, type=Path)
    evaluate.add_argument("--outcomes", required=True, type=Path)
    args = parser.parse_args()
    if args.command == "capture":
        previous = load_records(args.predictions)
        if any(item["case_id"] == args.case_id for item in previous):
            parser.error("Prediction already archived")
        assessment = json.loads(args.assessment.read_text(encoding="utf-8"))
        query = json.loads(args.query.read_text(encoding="utf-8"))
        profile = query.get("hardware_profile")
        if profile_identity(profile) is None or (query.get("provider"), query.get("driver_version")) != (assessment["provider"], assessment["driver_version"]):
            parser.error("The archived query must identify the same driver and a specific hardware profile")
        dimensions = assessment["global"].get("dimensions")
        prediction = {"case_id": args.case_id, "contributor_id": args.contributor_id, "provider": assessment["provider"],
                      "driver_version": assessment["driver_version"], "recorded_at": datetime.now(timezone.utc).isoformat(),
                      "hardware_profile": {field: profile.get(field) for field in ("vendor_id", "device_id", "subsys_id", "hardware_revision", "os_build")},
                      "stability_score": dimensions["stability"] if dimensions else None}
        args.predictions.parent.mkdir(parents=True, exist_ok=True)
        with args.predictions.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(prediction) + "\n")
        print(f"Archived {args.case_id}")
    else:
        if not args.predictions.exists() or not args.outcomes.exists():
            parser.error("Both evaluation files must exist (empty files are valid)")
        result = summarize(load_records(args.predictions), load_records(args.outcomes))
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
