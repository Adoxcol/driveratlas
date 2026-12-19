"""Fetch vendor notes and stage source excerpts for curator review."""
import argparse
import hashlib
import json
import re
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

ROOT = Path(__file__).resolve().parent
HOSTS = {"Nvidia": "nvidia.com", "Intel": "intel.com", "Amd": "amd.com", "Realtek": "realtek.com"}
MAX_BYTES = 12 * 1024 * 1024
PARSER_VERSION = 2


def allowed(url, provider):
    parsed = urlsplit(url)
    domain = HOSTS[provider]
    return (parsed.scheme == "https" and not parsed.username and not parsed.password
            and parsed.port in (None, 443) and parsed.hostname is not None
            and (parsed.hostname == domain or parsed.hostname.endswith("." + domain)))


class VendorRedirect(HTTPRedirectHandler):
    def __init__(self, provider):
        self.provider = provider

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not allowed(newurl, self.provider):
            raise ValueError("Redirect outside the vendor domain")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(url, provider):
    if not allowed(url, provider):
        raise ValueError("Expected an official HTTPS vendor URL")
    opener = build_opener(VendorRedirect(provider))
    with opener.open(Request(url, headers={"User-Agent": "DriverAtlas-Curation/1.0"}), timeout=30) as response:
        data = response.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise ValueError("Document exceeds size limit")
        return data, response.geturl()


class NotesParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.lines = []
        self.links = []
        self.parts = []
        self.ignored = 0

    def flush(self):
        line = " ".join("".join(self.parts).split())
        if line:
            self.lines.append(line)
        self.parts.clear()

    def handle_starttag(self, tag, attrs):
        if tag in {"script", "style"}:
            self.ignored += 1
        if self.ignored:
            return
        if tag in {"h1", "h2", "h3", "h4", "li", "p", "tr", "br"}:
            self.flush()
        if tag == "a":
            self.links.extend(value for name, value in attrs if name == "href" and value)

    def handle_endtag(self, tag):
        if tag in {"script", "style"}:
            self.ignored = max(0, self.ignored - 1)
        if not self.ignored and tag in {"h1", "h2", "h3", "h4", "li", "p", "tr"}:
            self.flush()

    def handle_data(self, data):
        if not self.ignored:
            self.parts.append(data)


def parse_document(data):
    if data.startswith(b"%PDF-"):
        with tempfile.TemporaryDirectory() as tmp:
            pdf = Path(tmp) / "notes.pdf"
            pdf.write_bytes(data)
            result = subprocess.run(["pdftotext", "-layout", str(pdf), "-"], check=True,
                                    capture_output=True, timeout=35)
            return result.stdout.decode("utf-8", errors="replace").splitlines(), []
    parser = NotesParser()
    parser.feed(data.decode("utf-8", errors="replace"))
    parser.flush()
    return parser.lines, parser.links


def candidates(lines, provider, url):
    section = None
    results = {}
    for raw in lines:
        line = " ".join(raw.split()).strip("•->* ")
        if re.search(r"\.{5,}\s*\d+$", line):
            continue
        lower = re.sub(r"^\d+(?:\.\d+)+\s+", "", line.lower().rstrip(":"))
        if provider == "Nvidia" and ".pdf" in url.lower():
            # Chapter headings in the PDF contain unrelated historical and platform notes.
            numbered = re.match(r"^(\d+\.\d+(?:\.\d+)*)\s+", line)
            if numbered and numbered.group(1) not in {"3.1", "3.2"}:
                if not numbered.group(1).startswith(("3.1.", "3.2.")):
                    section = None
                continue
            if re.match(r"^(known|open|unresolved|fixed|resolved) issues\b", lower) and not numbered:
                continue
        if re.match(r"^(known|open|unresolved) issues\b", lower):
            section = "open"
            continue
        if re.match(r"^(key issues fixed and changes|fixed issues|resolved issues|bug fixes)\b", lower):
            section = "change" if "and changes" in lower else "fixed"
            continue
        if re.match(r"^(notes|legal notices|additional information|packaged contents|supported products|compatib|installing|disclaimer|copyright|issues not caused|chapter|highlights|new game support|new feature support)\b", lower):
            section = None
        if not section or len(line) < 18 or len(line) > 500:
            continue
        if not re.search(r"crash|timeout|fail|error|flicker|corrupt|stabil|connect|performance|disabled|vulnerab|regulatory|incorrect|unable|installing|improv", lower):
            continue
        identity = hashlib.sha256(f"{provider}\0{url}\0{section}\0{line}".encode()).hexdigest()[:24]
        results[identity] = {"id": identity, "provider": provider, "url": url,
                             "section": section, "excerpt": line}
    return list(results.values())


def save_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False) as stream:
        json.dump(value, stream, indent=2, ensure_ascii=False)
        stream.write("\n")
        temp = Path(stream.name)
    temp.replace(path)


def monitor(source, work):
    provider = source["provider"]
    data, url = fetch(source["url"], provider)
    lines, links = parse_document(data)
    if source.get("discover"):
        pattern = re.compile(source["discover"], re.I)
        discovered = list(dict.fromkeys(urljoin(url, link) for link in links
                                       if pattern.search(link) and allowed(urljoin(url, link), provider)))
        if not discovered:
            raise ValueError("No linked release notes found; review the vendor page")
        data, url = fetch(discovered[0], provider)
        lines, _ = parse_document(data)
    digest = hashlib.sha256(data).hexdigest()
    base = work / source["id"]
    previous = base / "latest.json"
    last = json.loads(previous.read_text(encoding="utf-8")) if previous.exists() else {}
    if last.get("parser_version") == PARSER_VERSION and last.get("sha256") == digest:
        return "unchanged"
    drafts = candidates(lines, provider, url)
    if not drafts:
        raise ValueError("No recognizable advisory excerpts; review document format")
    content_digest = hashlib.sha256(json.dumps(drafts, sort_keys=True).encode()).hexdigest()
    if last.get("parser_version") == PARSER_VERSION and last.get("content_sha256") == content_digest:
        return "unchanged advisory content"
    snapshot = {"sha256": digest, "url": url, "checked_at": datetime.now(timezone.utc).isoformat(),
                "content_sha256": content_digest, "parser_version": PARSER_VERSION, "drafts": drafts}
    save_json(base / f"{content_digest}.json", snapshot)
    save_json(previous, snapshot)
    return f"{len(drafts)} candidate excerpts"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sources", type=Path, default=ROOT / "sources.json")
    parser.add_argument("--work", type=Path, default=ROOT / "work")
    parser.add_argument("--interval-minutes", type=int, default=0)
    args = parser.parse_args()
    if args.interval_minutes and args.interval_minutes < 15:
        parser.error("Use an interval of at least 15 minutes")
    while True:
        failures = 0
        for source in json.loads(args.sources.read_text(encoding="utf-8")):
            if not re.fullmatch(r"[a-z0-9-]+", source["id"]):
                parser.error("Invalid source ID")
            try:
                print(f"{source['id']}: {monitor(source, args.work)}", flush=True)
            except (OSError, ValueError, subprocess.SubprocessError) as error:
                failures += 1
                print(f"{source['id']}: {error}", flush=True)
        if not args.interval_minutes:
            return int(failures > 0)
        time.sleep(args.interval_minutes * 60)


if __name__ == "__main__":
    raise SystemExit(main())
