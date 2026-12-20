"""Review extracted vendor excerpts and export only approved structured advisories."""
import argparse
import json
import re
from datetime import date, datetime, timezone
from pathlib import Path
from urllib.parse import urldefrag

from monitor import ROOT, allowed, save_json
from community_monitor import issue_url_allowed, forum_url_allowed


def load_drafts(work):
    drafts = {}
    snapshots = []
    for path in sorted(work.glob("*/*.json")):
        if path.name == "latest.json" or len(path.stem) != 64:
            continue
        snapshot = json.loads(path.read_text(encoding="utf-8"))
        snapshots.append((snapshot.get("checked_at", ""), path.name, snapshot["drafts"]))
    for _, _, items in sorted(snapshots, key=lambda item: item[:2]):
        for draft in items:
            drafts[draft["id"]] = draft
    return drafts


def decisions(work):
    return {p.stem: json.loads(p.read_text(encoding="utf-8")) for p in (work / "reviews").glob("*.json")}


def validate_report(draft, report):
    community = draft.get("source_kind") == "ForumReport"
    if community:
        if report.get("provider") not in draft["provider_hints"] or report.get("source_kind") != "ForumReport":
            raise ValueError("Review the reported vendor and preserve community classification")
        source_url = report.get("source_url", "")
        source_valid = (issue_url_allowed(source_url, draft["repository"]) if "repository" in draft
                        else forum_url_allowed(source_url, draft.get("feed")))
        if not source_valid or source_url != draft["url"]:
            raise ValueError("Community report must cite the original issue")
        if report.get("resolved") is not False or not report.get("hardware_model") or not report.get("configuration"):
            raise ValueError("Community reports need a reported model, scenario and unresolved status")
    else:
        if report.get("provider") != draft["provider"] or report.get("source_kind") != "OfficialErrata":
            raise ValueError("Provider and official source classification must match the candidate")
        if not allowed(report.get("source_url", ""), draft["provider"]) or urldefrag(report["source_url"])[0] != urldefrag(draft["url"])[0]:
            raise ValueError("Report must cite the candidate's official document")
    pattern = r"\d+\.\d+" if report["provider"] == "Nvidia" else r"\d+\.\d+\.\d+\.\d+"
    if not re.fullmatch(pattern, report.get("driver_version", "")):
        raise ValueError("A verified installed driver version is required")
    if type(report.get("resolved")) is not bool or (draft["section"] in {"open", "fixed"} and report["resolved"] != (draft["section"] == "fixed")):
        raise ValueError("Resolved status must match the documented issue section")
    if not report.get("summary", "").strip() or len(report["summary"]) > 280:
        raise ValueError("Enter a concise, reviewed issue summary")
    if report.get("severity") not in {"Info", "Low", "Medium", "High", "Critical"}:
        raise ValueError("Select a recognized severity")
    if report.get("category") not in {"Bsod", "BlackScreen", "DisplayFlicker", "GamingCrash", "Stuttering", "FpsRegression",
                                      "HighCpuUsage", "ExcessivePower", "SleepWake", "WifiDisconnect", "AudioIssue",
                                      "InstallFailure", "MultiMonitor", "SecurityVulnerability", "Other"}:
        raise ValueError("Select a recognized issue category")
    for field, length in (("hardware_vendor_id", 4), ("hardware_device_id", 4), ("subsys_id", 8)):
        if report.get(field) and not re.fullmatch(rf"[0-9a-fA-F]{{{length}}}", report[field]):
            raise ValueError(f"Invalid {field}")
    if report.get("os_family") not in (None, "Windows10", "Windows11"):
        raise ValueError("Invalid OS family")
    if report.get("workaround") and (not isinstance(report["workaround"], str) or len(report["workaround"]) > 280):
        raise ValueError("Enter a concise reviewed workaround")
    if date.fromisoformat(report["published_on"]) > date.today():
        raise ValueError("Publication date cannot be in the future")
    if not community and draft["provider"] != "Nvidia" and not (report.get("hardware_vendor_id") and report.get("hardware_device_id")):
        raise ValueError("Record the verified vendor and device IDs")
    report = {key: value for key, value in report.items() if value != ""}
    report.setdefault("cisa_kev", False)
    if community:
        report.update(cisa_kev=False, cvss_score=None)
    report.update(id=f"curated-{draft['id']}", reproduced=False, is_positive_outcome=False,
                  corroboration_count=1)
    return report


def record_decision(work, draft, status, reason, report=None):
    if status not in {"approved", "rejected", "deferred"}:
        raise ValueError("Unknown review decision")
    if not reason.strip():
        raise ValueError("Document the verification or rejection reason")
    path = work / "reviews" / f"{draft['id']}.json"
    if path.exists():
        raise ValueError("This candidate already has a recorded decision")
    saved = {"status": status, "reason": reason, "reviewed_at": datetime.now(timezone.utc).isoformat(),
             "candidate": draft}
    if status == "approved":
        saved["report"] = validate_report(draft, report)
    save_json(path, saved)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, default=ROOT / "work")
    sub = parser.add_subparsers(dest="command", required=True)
    listing = sub.add_parser("list")
    listing.add_argument("--all", action="store_true")
    show = sub.add_parser("show")
    show.add_argument("id")
    approve = sub.add_parser("approve")
    approve.add_argument("id")
    approve.add_argument("--report", required=True, type=Path)
    approve.add_argument("--verification", required=True)
    reject = sub.add_parser("reject")
    reject.add_argument("id")
    reject.add_argument("--reason", required=True)
    defer = sub.add_parser("defer")
    defer.add_argument("id")
    defer.add_argument("--reason", required=True)
    export = sub.add_parser("export")
    export.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    drafts = load_drafts(args.work)
    reviewed = decisions(args.work)
    try:
        if args.command == "list":
            for identifier, draft in sorted(drafts.items()):
                status = reviewed.get(identifier, {}).get("status", "pending")
                if args.all or status == "pending":
                    print(f"{identifier}  {status:8}  {draft['provider']}  {draft['section']}  {draft['excerpt'][:100]}")
        elif args.command == "export":
            approved = [item["report"] for item in reviewed.values() if item["status"] == "approved"]
            save_json(args.output, sorted(approved, key=lambda item: item["id"]))
            print(f"Exported {len(approved)} approved advisories")
        elif args.command == "show":
            print(json.dumps(reviewed.get(args.id, drafts[args.id]), indent=2, ensure_ascii=False))
        elif args.command == "approve":
            draft = drafts[args.id]
            report = json.loads(args.report.read_text(encoding="utf-8"))
            record_decision(args.work, draft, "approved", args.verification, report)
            print(f"Approved {args.id}")
        else:
            status = "deferred" if args.command == "defer" else "rejected"
            record_decision(args.work, drafts[args.id], status, args.reason)
            print(f"{status.title()} {args.id}")
    except (KeyError, ValueError, OSError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
