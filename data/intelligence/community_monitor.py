"""Collect public driver-related issue links from configured GitHub repositories."""
import argparse
import hashlib
import json
import re
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from xml.etree import ElementTree
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from monitor import ROOT, MAX_BYTES, save_json
from community_extract import extract_hints


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ValueError("Unexpected API redirect")


def issue_url_allowed(url, repository):
    parsed = urlsplit(url)
    return (parsed.scheme == "https" and parsed.netloc == "github.com"
            and re.fullmatch(rf"/{re.escape(repository)}/issues/\d+", parsed.path, re.I) is not None
            and not parsed.query and not parsed.fragment)


FORUM_FEEDS = {
    "https://forums.developer.nvidia.com/tag/windows.rss": "Nvidia",
    "https://community.intel.com/latest.rss": "Intel",
    "https://learn.microsoft.com/api/search/rss?search=Windows+11+graphics+driver+crash&locale=en-us&%24filter=category+eq+%27QnA%27": "Unknown",
}


def forum_url_allowed(url, feed=None):
    parsed = urlsplit(url)
    hosts = {urlsplit(feed).netloc} if feed in FORUM_FEEDS else {urlsplit(item).netloc for item in FORUM_FEEDS} if feed is None else set()
    pattern = r"/en-us/answers/questions/\d+/[^/]+" if parsed.netloc == "learn.microsoft.com" else r"/t/[^/]+/\d+(?:/\d+)?"
    return (parsed.scheme == "https" and parsed.netloc in hosts
            and re.fullmatch(pattern, parsed.path) is not None
            and not parsed.query and not parsed.fragment)


def safe_title(title):
    title = re.sub(r"https?://\S+|[\w.+-]+@[\w.-]+\.[\w-]+|\b(?:\d{1,3}\.){3}\d{1,3}\b", "[redacted]", title)
    return " ".join(title.split())[:180]


def provider_hints(text):
    return [provider for provider, pattern in {
        "Nvidia": r"\bnvidia\b|\bgeforce\b|\brtx\s*\d{4}", "Amd": r"\bradeon\b|\bamd\b",
        "Intel": r"\bintel\b|\barc\s+[ab]\d{3}", "Realtek": r"\brealtek\b|\brtl\d{4}",
    }.items() if re.search(pattern, text)]


def issue_candidate(issue, repository):
    if "pull_request" in issue or not issue_url_allowed(issue.get("html_url", ""), repository):
        return None
    title = issue.get("title") or ""
    body = issue.get("body") or ""
    text = (title + "\n" + body[:80000]).lower()
    if not re.search(r"\bwindows\b|win(?:10|11)\b", text) or not re.search(r"\bdriver[s]?\b", text):
        return None
    hints = provider_hints(text)
    if not hints:
        return None
    versions = sorted(set(re.findall(r"\b(?:graphics\s+)?drivers?(?:\s+version)?\s*[:=v]?\s*(\d{1,5}(?:\.\d{1,5}){1,3})\b", text)))
    identifier = hashlib.sha256(("community\0" + issue["html_url"]).encode()).hexdigest()[:24]
    return {
        "id": identifier, "provider": hints[0] if len(hints) == 1 else "Unknown",
        "provider_hints": hints, "source_kind": "ForumReport", "url": issue["html_url"],
        "section": "community", "excerpt": safe_title(title), "driver_version_hints": versions,
        "repository": repository, "created_at": issue.get("created_at"), "updated_at": issue.get("updated_at"),
        **extract_hints(title, body[:80000]),
    }


def search(source):
    repository = source["repository"]
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
        raise ValueError("Invalid configured repository")
    query = urlencode({"q": f"repo:{repository} is:issue {source['query']}", "sort": "updated", "order": "desc", "per_page": 50})
    request = Request("https://api.github.com/search/issues?" + query, headers={
        "User-Agent": "DriverAtlas-Curation/1.0", "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    })
    with build_opener(NoRedirect()).open(request, timeout=30) as response:
        data = response.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise ValueError("Response exceeds size limit")
        items = json.loads(data)["items"]
    return [candidate for issue in items if (candidate := issue_candidate(issue, repository)) is not None]


def forum_search(source):
    feed = source["feed"]
    if feed not in FORUM_FEEDS or source.get("provider") != FORUM_FEEDS[feed]:
        raise ValueError("Unsupported forum feed; configure a reviewed, official endpoint")
    provider = FORUM_FEEDS[feed]
    request = Request(feed, headers={"User-Agent": "DriverAtlas-Curation/1.0"})
    with build_opener(NoRedirect()).open(request, timeout=30) as response:
        data = response.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise ValueError("Feed exceeds size limit")
    if b"<!DOCTYPE" in data.upper() or b"<!ENTITY" in data.upper():
        raise ValueError("Unexpected XML declaration")
    candidates = []
    for item in ElementTree.fromstring(data).findall("./channel/item"):
        title = item.findtext("title", "")
        body = re.sub(r"<[^>]+>", " ", item.findtext("description", ""))
        text = (title + " " + body[:80000]).lower()
        url = item.findtext("link", "")
        if not forum_url_allowed(url, feed) or not re.search(r"\bwindows\b|win(?:10|11)\b", text) or not re.search(r"\bdriver[s]?\b|device lost|driver timeout", text):
            continue
        hints = extract_hints(title, body[:80000])
        vendors = provider_hints(text) if provider == "Unknown" else [provider]
        if not vendors:
            continue
        versions = sorted(set(re.findall(r"\b\d{3}\.\d{2}\b", text))) if provider == "Nvidia" else hints["installed_version_hints"]
        published = item.findtext("pubDate")
        created_at = parsedate_to_datetime(published).isoformat() if published else None
        candidates.append({"id": hashlib.sha256(("community\0" + url).encode()).hexdigest()[:24],
                           "provider": vendors[0] if len(vendors) == 1 else "Unknown", "provider_hints": vendors, "source_kind": "ForumReport",
                           "url": url, "section": "community", "excerpt": safe_title(title),
                           "driver_version_hints": versions, "feed": feed, "created_at": created_at,
                           **hints})
    return candidates


def monitor_community(source, work):
    drafts = forum_search(source) if "feed" in source else search(source)
    base = work / source["id"]
    digest = hashlib.sha256(json.dumps(drafts, sort_keys=True).encode()).hexdigest()
    snapshot = base / f"{digest}.json"
    if snapshot.exists():
        return f"{len(drafts)} candidates (unchanged)"
    save_json(snapshot, {"sha256": digest, "checked_at": datetime.now(timezone.utc).isoformat(), "drafts": drafts})
    return f"{len(drafts)} candidate community reports"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sources", type=Path, default=ROOT / "community-sources.json")
    parser.add_argument("--work", type=Path, default=ROOT / "work")
    parser.add_argument("--interval-minutes", type=int, default=0)
    args = parser.parse_args()
    if args.interval_minutes and args.interval_minutes < 60:
        parser.error("Community polling must be at least hourly")
    while True:
        failures = 0
        github_limited = False
        for source in json.loads(args.sources.read_text(encoding="utf-8")):
            if not re.fullmatch(r"[a-z0-9-]+", source["id"]):
                parser.error("Invalid source identifier")
            if github_limited and "repository" in source:
                continue
            try:
                print(f"{source['id']}: {monitor_community(source, args.work)}", flush=True)
            except (OSError, ValueError, ElementTree.ParseError) as error:
                failures += 1
                print(f"{source['id']}: {error}", flush=True)
                if "repository" in source and getattr(error, "code", None) in (403, 429):
                    github_limited = True
        if not args.interval_minutes:
            return int(failures > 0)
        time.sleep(args.interval_minutes * 60)


if __name__ == "__main__":
    raise SystemExit(main())
