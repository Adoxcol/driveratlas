"""Private review dashboard. Reach via localhost or an SSH tunnel."""
import argparse
import html
import json
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

from cluster import find_clusters
from ai_review import result_for, queue_review
from monitor import ROOT
from review import decisions, load_drafts, record_decision


def esc(value):
    return html.escape(str(value), quote=True)


CSS = """*{box-sizing:border-box}body{margin:0;background:#10151e;color:#e4e9f3;font:15px system-ui}main{max-width:1180px;margin:auto;padding:32px 24px}h1{font-size:30px;margin:0}h2{font-size:19px;margin:24px 0 12px}p{color:#aab7c9;line-height:1.55}a{color:#8fb9ff}header{display:flex;align-items:center;justify-content:space-between;gap:12px}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:24px 0}.card,article{background:#1b2534;border:1px solid #2d3b50;border-radius:12px;padding:18px}.card strong{display:block;font-size:25px;color:#fff}.list{display:grid;gap:10px}article h3{margin:0 0 8px;font-size:16px}small{color:#aab7c9}input,select,textarea,button,.button{font:inherit;border-radius:7px;border:1px solid #41536b;padding:10px 12px;background:#121c29;color:#e4e9f3}button,.button{background:#244d86;cursor:pointer;text-decoration:none;font-weight:600}form.filters{display:flex;flex-wrap:wrap;gap:10px}form.filters input{flex:1;min-width:180px}label{display:block;margin:15px 0 5px;color:#b8c5d7}textarea{width:100%;min-height:100px}textarea.report{min-height:350px;font:13px ui-monospace,monospace}.muted{color:#aab7c9}.badge{display:inline-block;padding:4px 8px;border-radius:8px;background:#344159;font-size:12px}pre{white-space:pre-wrap;overflow-wrap:anywhere;color:#c6d5e8}.error{color:#ffc3b9}.actions{display:flex;gap:10px;flex-wrap:wrap;margin-top:16px}.row{display:flex;justify-content:space-between;align-items:center;gap:12px}.row h3{overflow-wrap:anywhere}.row a{white-space:nowrap}@media(max-width:600px){main{padding:18px 12px}header,.row{align-items:flex-start;flex-direction:column}}"""


def page(title, content):
    return ("<!DOCTYPE html><html lang='en'><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
            f"<title>{esc(title)} · DriverAtlas</title><style>{CSS}</style><main>{content}</main></html>")


def dashboard(work, query):
    drafts, reviewed = load_drafts(work), decisions(work)
    statuses = {key: reviewed.get(key, {}).get("status", "pending") for key in drafts}
    clusters = find_clusters(drafts.values())
    ai_results = {key: result for key, draft in drafts.items() if (result := result_for(work, draft)) is not None}
    wanted = query.get("status", ["pending"])[0]
    term = query.get("q", [""])[0][:120].lower()
    ai_filter = query.get("ai", [""])[0]
    candidates = [(key, draft) for key, draft in drafts.items() if (wanted == "all" or statuses[key] == wanted)
                  and term in json.dumps(draft, ensure_ascii=False).lower()
                  and (not ai_filter or ai_results.get(key, {}).get("recommendation") == ai_filter)]
    candidates.sort(key=lambda entry: (entry[1].get("updated_at") or entry[1].get("created_at") or "", entry[0]), reverse=True)
    try:
        offset = max(0, int(query.get("offset", ["0"])[0]))
    except ValueError:
        offset = 0
    options = "".join(f"<option value='{status}' {'selected' if status == wanted else ''}>{status.title()}</option>" for status in ("pending", "approved", "rejected", "deferred", "all"))
    cards = "".join(f"<div class='card'><small>{esc(label)}</small><strong>{count}</strong></div>" for label, count in [
        ("Candidates", len(drafts)), ("Pending review", sum(s == "pending" for s in statuses.values())),
        ("Approved", sum(s == "approved" for s in statuses.values())), ("AI reviewed", len(ai_results)), ("Possible recurring groups", len(clusters))])
    rows = []
    for key, draft in candidates[offset:offset+50]:
        source = draft.get("repository") or urlsplit(draft["url"]).hostname
        ai = ai_results.get(key)
        ai_badge = f" <span class='badge'>AI: {esc(ai['recommendation'].replace('_', ' '))}</span>" if ai else ""
        rows.append(f"<article class='row'><div><span class='badge'>{esc(statuses[key])}</span>{ai_badge} <small>{esc(draft['provider'])} · {esc(source)}</small>"
                    f"<h3>{esc(draft['excerpt'])}</h3><small>{esc(', '.join(draft.get('installed_version_hints', draft.get('driver_version_hints', []))))}</small></div>"
                    f"<a class='button' href='/candidate?{esc(urlencode({'id': key}))}'>Review</a></article>")
    links = []
    for label, next_offset in (("Previous", offset-50), ("Next", offset+50)):
        if 0 <= next_offset < len(candidates):
            links.append(f"<a class='button' href='/?{esc(urlencode({'status': wanted, 'q': term, 'offset': next_offset, 'ai': ai_filter}))}'>{label}</a>")
    ai_options = "".join(f"<option value='{value}' {'selected' if value == ai_filter else ''}>{label}</option>" for value, label in (("", "All AI states"), ("recommend_review", "AI recommends review"), ("reject", "AI suggests rejection"), ("insufficient_evidence", "AI needs evidence")))
    return page("Review queue", f"<header><div><h1>Intelligence review</h1><p>Review source evidence before publishing advisories.</p></div><a class='button' href='/export'>Export approved JSON</a></header>"
                f"<div class='grid'>{cards}</div><a href='/clusters'>View possible recurring complaints →</a><h2>Evidence queue</h2>"
                f"<form class='filters'><input name='q' placeholder='Search hardware, symptoms, source' value='{esc(term)}'><select name='status'>{options}</select><select name='ai'>{ai_options}</select><button>Filter</button></form>"
                f"<p>{len(candidates)} matching candidates</p><div class='list'>{''.join(rows) or '<article>No matching candidates.</article>'}</div><div class='actions'>{''.join(links)}</div>")


def candidate_page(work, key, csrf):
    draft = load_drafts(work)[key]
    review = decisions(work).get(key)
    source_kind = draft.get("source_kind", "OfficialErrata")
    versions = draft.get("installed_version_hints") or draft.get("driver_version_hints", [])
    models = draft.get("hardware_model_hints", {}).get(draft["provider"], [])
    template = {"provider": draft["provider"], "source_kind": source_kind, "source_url": draft["url"],
                "driver_version": versions[0] if len(versions) == 1 else "", "hardware_model": models[0] if len(models) == 1 else "",
                "hardware_vendor_id": "", "hardware_device_id": "", "configuration": "", "published_on": (draft.get("created_at") or "")[:10],
                "summary": "", "category": "Other", "severity": "Info", "resolved": draft["section"] == "fixed", "workaround": None}
    ai_panel = ""
    ai = result_for(work, draft)
    if not review:
        queued = (work / "ai-queue" / f"{key}.json").exists()
        ai_panel = "<h2>AI review</h2><article><p>Gemini reviews the original public source. Suggestions require independent curator verification before approval.</p>"
        if ai:
            ai_panel += f"<span class='badge'>{esc(ai['recommendation'].replace('_', ' '))}</span><p>{esc(ai['reason'])}</p><small>{esc(ai['model'])} · {esc(ai['reviewed_at'])}</small>"
            if ai.get("proposed_report"):
                template = ai["proposed_report"]
        if queued:
            ai_panel += "<p>Queued for the next AI review batch.</p>"
        else:
            ai_panel += (f"<form method='post' action='/ai-review'><input type='hidden' name='csrf' value='{csrf}'>"
                         f"<input type='hidden' name='id' value='{esc(key)}'><button>Queue AI review</button></form>")
        ai_panel += "</article>"
    form = (f"<form method='post' action='/decision'><input type='hidden' name='csrf' value='{csrf}'><input type='hidden' name='id' value='{esc(key)}'>"
            f"<label for='report'>Reviewed report (JSON)</label><textarea id='report' name='report' class='report'>{esc(json.dumps(template, indent=2))}</textarea>"
            "<label for='reason'>Verification or rejection reason</label><textarea id='reason' name='reason' required placeholder='Describe what you verified at the source'></textarea>"
            "<div class='actions'><button name='action' value='approved'>Approve for export</button><button name='action' value='rejected'>Reject candidate</button><button name='action' value='deferred'>Defer for evidence</button></div></form>")
    if review:
        form = f"<h2>Recorded decision</h2><pre>{esc(json.dumps(review, indent=2, ensure_ascii=False))}</pre>"
    return page("Candidate", f"<a href='/'>← Review queue</a><h1>{esc(draft['excerpt'])}</h1><p>{esc(source_kind)} · {esc(draft['provider'])}</p>"
                f"<a href='{esc(draft['url'])}' rel='noreferrer noopener' target='_blank'>Open original source ↗</a>"
                f"<h2>Extracted hints</h2><pre>{esc(json.dumps(draft, indent=2, ensure_ascii=False))}</pre>"
                + ai_panel + "<p>Check the exact installed version, hardware and scenario. Workaround mentions may describe failed attempts. Approved entries are exported for the existing authenticated publisher.</p>" + form)


class Handler(BaseHTTPRequestHandler):
    def send(self, status, content, media="text/html; charset=utf-8"):
        data = content.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", media)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        self.end_headers()
        self.wfile.write(data)

    def allowed_host(self):
        return self.headers.get("Host") in {f"localhost:{self.server.server_port}", f"127.0.0.1:{self.server.server_port}"}

    def do_GET(self):
        if not self.allowed_host():
            return self.send(403, "Use localhost", "text/plain")
        path = urlsplit(self.path)
        query = parse_qs(path.query)
        try:
            if path.path == "/":
                return self.send(200, dashboard(self.server.work, query))
            if path.path == "/candidate":
                return self.send(200, candidate_page(self.server.work, query["id"][0], self.server.csrf))
            if path.path == "/clusters":
                clusters = find_clusters(load_drafts(self.server.work).values())
                entries = []
                for cluster in clusters:
                    links = " ".join(f"<a href='/candidate?{esc(urlencode({'id': key}))}'>{esc(key[:8])}</a>" for key in cluster['candidate_ids'])
                    entries.append(f"<article><h3>{esc(cluster['model_hint'])} · {esc(cluster['version_hint'])} · {esc(cluster['symptom_hint'])}</h3><p>{cluster['distinct_topics']} topics · {cluster['distinct_sources']} source groups</p>{links}</article>")
                return self.send(200, page("Recurring complaints", "<a href='/'>← Review queue</a><h1>Possible recurring complaints</h1><p>Groups share extracted hints. Source independence and driver causation require review.</p><div class='list'>" + ("".join(entries) or "<article>No matching groups yet.</article>") + "</div>"))
            if path.path == "/export":
                approved = [item["report"] for item in decisions(self.server.work).values() if item["status"] == "approved"]
                return self.send(200, json.dumps(sorted(approved, key=lambda item: item["id"]), indent=2), "application/json")
            return self.send(404, "Not found", "text/plain")
        except (ValueError, KeyError, OSError) as exc:
            return self.send(400, page("Review error", f"<a href='/'>Review queue</a><p class='error'>{esc(exc)}</p>"))

    def do_POST(self):
        if not self.allowed_host() or self.path not in {"/decision", "/ai-review"}:
            return self.send(403, "Forbidden", "text/plain")
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 32768 or self.headers.get_content_type() != "application/x-www-form-urlencoded":
                return self.send(400, "Invalid form", "text/plain")
            form = parse_qs(self.rfile.read(length).decode("utf-8"))
            if not secrets.compare_digest(form.get("csrf", [""])[0], self.server.csrf):
                return self.send(403, "Invalid form token", "text/plain")
            key = form["id"][0]
            draft = load_drafts(self.server.work)[key]
            if self.path == "/ai-review":
                if key in decisions(self.server.work):
                    raise ValueError("Candidate already has a curator decision")
                queue_review(self.server.work, draft)
                self.send_response(303)
                self.send_header("Location", "/candidate?" + urlencode({"id": key}))
                self.end_headers()
                return
            action = form["action"][0]
            if action not in {"approved", "rejected", "deferred"}:
                raise ValueError("Invalid decision")
            report = json.loads(form["report"][0]) if action == "approved" else None
            if report is not None and not isinstance(report, dict):
                raise ValueError("Report must be a JSON object")
            record_decision(self.server.work, draft, action, form["reason"][0], report)
            self.send_response(303)
            self.send_header("Location", "/candidate?" + urlencode({"id": key}))
            self.end_headers()
        except (ValueError, KeyError, OSError, TypeError) as exc:
            return self.send(400, page("Review error", f"<a href='/'>Review queue</a><p class='error'>{esc(exc)}</p>"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, default=ROOT / "work")
    parser.add_argument("--port", type=int, default=8791)
    parser.add_argument("--bind", choices=("127.0.0.1", "0.0.0.0"), default="127.0.0.1", help="Use all interfaces inside a container published only on host loopback")
    args = parser.parse_args()
    server = HTTPServer((args.bind, args.port), Handler)
    server.work = args.work
    server.csrf = secrets.token_urlsafe(32)
    server.serve_forever()


if __name__ == "__main__":
    main()
