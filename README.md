# DriverAtlas

**The right driver. Not just the latest.**

DriverAtlas is an open-source, lightweight, native Rust Windows driver manager designed to detect hardware natively via Windows APIs, inspect installed drivers, and (in upcoming phases) surface community-verified driver stability, security, and hardware-specific compatibility recommendations.

## Status: Phase 3 — Community Intelligence Engine & Central Server

Implemented in Phases 1–3:
- **Native Windows Hardware & Driver Engine (`driveratlas-win-hw`)**: Enumerates present devices via `CfgMgr32`, reads SMBIOS OEM/motherboard identity via `GetSystemFirmwareTable`, inspects Windows build & HVCI state, classifies Inbox vs. OEM DCH vs. Generic DCH packages, and checks catalog/Authenticode signing via `WinVerifyTrust`.
- **Core Domain & Matching (`driveratlas-core`)**: 4-part Windows `DriverVersion` parsing/comparison/vendor formatting, PCI/USB/HDAUDIO/ACPI Hardware ID parser, PnP hardware/compatible ID rank matching, and `evaluate_device_candidates` comparison logic.
- **Provider Discovery & Verified Downloader (`driveratlas-providers`)**: Native WUA COM provider, Microsoft Update Catalog, NVIDIA, and Intel providers with strict HTTPS domain allowlisting, 64 KB chunked streaming to `.part` files, SHA-256 verification, cancellation cleanup, Authenticode checks, and `IntelligenceClient`.
- **Reputation & Compatibility Engine (`driveratlas-reputation`)**: Report deduplication, Empirical-Bayes scoring across 5 weighted dimensions, evidence confidence separation, minimum-evidence gate (`Insufficient data`), CVE/CISA KEV overrides, hardware-specific personal compatibility checks (e.g., GPU + multi-monitor), and untrusted text signal extraction.
- **Central Intelligence Server (`driveratlas-server`)**: Self-hostable modular monolith (`Axum` + `Tokio` + `SQLite WAL`) exposing `/health`, `/v1/reputation/query`, `/v1/reports`, and `/v1/ingest/text`.
- **Local SQLite Cache (`driveratlas-storage`)**: WAL-mode SQLite persistence for scan snapshots, UI settings, and offline reputation caching.
- **CLI (`driveratlas-cli`)**: `scan`, `info`, `history`, `bench`, `check`, `download`, and `intelligence` commands.
- **Native Desktop GUI (`driveratlas-desktop`)**: Slint dashboard with a device-health overview, searchable device inspector, driver update comparisons, download verification, scan history, and optional intelligence. Supports light and dark themes with automated contrast checks, larger text, status symbols, keyboard navigation (`Alt+1..8`, `F5`, `↑`/`↓`), and a software-renderer fallback.

## Benchmarks

Measured on Windows 11 Pro 26H2 (Build 26300.10251, x86_64, `Micro-Star International Co., Ltd. X670E GAMING PLUS WIFI (MS-7E16)`), `cargo build --release --workspace` (`opt-level = "s"`, thin LTO, stripped):

| Metric | Target | Measured Result |
|---|---|---|
| Hardware scan latency (240 devices, incl. catalog/Authenticode verification) | < 3,000 ms | **363 ms min / 381 ms median / 401 ms max** |
| CLI process private memory (`driveratlas.exe bench`) | — | **4.73 MB** |
| `driveratlas.exe` release binary size (Phase 3) | < 25 MB | **4.08 MB** (4,276,224 bytes) |
| `driveratlas-desktop.exe` release binary size (Phase 3 build) | < 25 MB | **11.88 MB** (12,462,080 bytes) |
| `driveratlas-server.exe` release binary size (Phase 3) | — | **3.08 MB** (3,225,088 bytes) |

## Building & Running

```powershell
cargo test --workspace
cargo run -p driveratlas-cli -- info
cargo run -p driveratlas-cli -- scan --save
cargo run -p driveratlas-cli -- check
cargo run -p driveratlas-cli -- bench --iterations 5
cargo run -p driveratlas-desktop
```

Self-hosting the optional central intelligence server:

```powershell
cargo run -p driveratlas-server -- --bind 127.0.0.1:8787 --db driveratlas-server.db
cargo run -p driveratlas-cli -- intelligence --server http://127.0.0.1:8787
```

Health and reputation queries are public. To enable report submission and text ingestion, set `DRIVERATLAS_REPORT_WRITE_TOKEN` on the server before starting it. Use a randomly generated secret of at least 32 characters from `A–Z`, `a–z`, `0–9`, `-`, and `_`. Both write endpoints require `Authorization: Bearer <token>`. Keep the token with trusted curators and send it over HTTPS for remote access. Curators are responsible for checking source classifications and evidence before submitting them.

Reports stored before write authentication was introduced remain in SQLite and are excluded from reputation scores. Review their sources and resubmit the reports you can verify through the authenticated API.

For independently verified machine tests, submit each reviewed outcome through the authenticated `/v1/reports` endpoint as `VerifiedTelemetry` or `ReproducedBug`. Assign each physical machine a random 128-bit ID encoded as 32 hex digits in `machine_id`. Reuse it across retests, even if the source link changes. Keep the mapping private and avoid serial numbers or device instance IDs. Leave `id` empty for automatic report IDs. Include `hardware_vendor_id`, `hardware_device_id`, and the numeric Windows `os_build`. Use `configuration` for test notes and structured fields for applicability. A shared source can cover multiple machines, but each machine contributes once per driver version and matching profile. Reports without a machine ID retain the original source-based rule. Community posts and unreviewed feedback remain excluded from scoring.

Use PowerShell 7 to dry-run a vendor advisory manifest. The script validates the batch and prints each record's ID, version, and source. To import, set the same curator token in the importing shell and target the server's private write endpoint.

```powershell
./data/intelligence/import-advisories.ps1
./data/intelligence/import-advisories.ps1 -Apply -Server http://127.0.0.1:8787
```

Reuse an advisory's ID when correcting it. A retry updates those same records. Verify the installed driver version for the affected device, including any difference between a download package's label and the version reported by Windows. Record known or resolved status, publication date, the original source, and any explicitly documented Windows or hardware conditions. Include the PCI revision when the verified INF or catalog hardware ID requires it. Vendor and security advisories can inform warnings. Stability scores use independent, relevant outcome evidence from curated telemetry and reproduced reports.

The vendor monitor uses Python 3 and `pdftotext` (Poppler or an equivalent installation). It compares source document hashes, extracts candidate excerpts, and keeps snapshots in the ignored `data/intelligence/work/` directory. The AMD RX 7900 XTX download page can discover newly linked driver notes. Intel and NVIDIA use official pinned PDFs; update their URLs as new releases are verified. Add additional approved release-note URLs to `sources.json` as vendors publish them.

```powershell
python data/intelligence/monitor.py
python data/intelligence/monitor.py --interval-minutes 1440
```

Candidate excerpts need review before publication. The monitor has no write credential and does not infer installed driver versions, hardware compatibility, or stability scores.

For a persistent Linux homelab worker, build the monitor container and mount a private draft directory. The default interval is daily. The container needs outbound HTTPS and the mounted directory needs to be writable by the selected user.

```bash
docker build -t driveratlas-monitor data/intelligence
mkdir -p intelligence-work
docker run -d --name driveratlas-monitor --restart unless-stopped --user "$(id -u):$(id -g)" --memory 128m --cpus 0.10 --pids-limit 32 --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp:size=48m -v "$PWD/intelligence-work:/work" driveratlas-monitor
```

Point `review.py --work` at that mounted directory to inspect candidates.

### Existing community driver reports

`community_monitor.py` searches configured public GitHub issue trackers through the GitHub API, including OBS Studio, Godot and DirectX Graphics Samples. It also follows NVIDIA Developer Forums' supported Windows RSS feed. It keeps links, issue titles and explicitly mentioned version hints for review. Raw issue bodies, usernames and linked attachments are excluded from stored drafts. Each issue has a stable candidate ID and can be updated on a later poll. Rate-limit or access-denied responses stop further GitHub searches in that pass. The collector does not treat a closed issue as evidence that a driver was fixed.

```powershell
python data/intelligence/community_monitor.py
python data/intelligence/community_monitor.py --interval-minutes 360
python data/intelligence/review.py list
```

Community reports can be approved only as `ForumReport`, with a reported model, installed driver version and scenario checked against the original issue. The desktop displays these as community reports, and the reputation engine excludes them from automated warnings and stability scoring. Different release naming schemes need manual version verification. Additional supported public feeds can be connected after checking their published access rules. Reddit collection requires approved access under its [Responsible Builder Policy](https://support.reddithelp.com/hc/en-us/articles/42728983564564-Responsible-Builder-Policy).

The local review queue keeps candidate decisions and verification notes in `work/reviews/`. Inspect a candidate, prepare a structured report using the verified installed version and hardware identifiers, and record the independent package/source verification. Rejected candidates stay out of the approved export. The exported manifest can be validated or imported through the existing curator-only importer.

```powershell
python data/intelligence/review.py list
python data/intelligence/review.py show <candidate-id>
python data/intelligence/review.py approve <candidate-id> --report reviewed.json --verification "Verified against the signed vendor INF and release notes"
python data/intelligence/review.py reject <candidate-id> --reason "Outside verified scope"
python data/intelligence/review.py export --output data/intelligence/work/approved.json
./data/intelligence/import-advisories.ps1 -Manifest data/intelligence/work/approved.json
```

### Voluntary driver feedback

After a fresh scan and Intelligence query, choose **Give feedback** on a driver, select an outcome, inspect the exact payload and destination, and press **Send feedback**. The request includes an endpoint-specific random contributor ID, component hardware identifiers, the recorded driver version, Windows build, and the chosen outcome. Rollback feedback needs a saved scan showing the newer driver. Device instance IDs, serial numbers, and logs are excluded from the payload.

An operator can accept feedback by starting the server with `--enable-feedback` and exposing `POST /v1/feedback`. It is disabled by default. Feedback is stored in a separate, limited inbox and repeat submissions for the same contributor, hardware, and driver update the existing entry. Authorized curators can retrieve it through `GET /v1/feedback/inbox` using the report-write bearer token. Self-reported outcomes require verification before they can inform reputation scores.

The hosted beta Intelligence endpoint is `https://driveratlas-intel.themozlab.com`. It accepts opt-in feedback and publicly exposes only health, reputation queries and feedback submission. The private inbox can be exported on the Docker host without exposing curator APIs or a standing public credential:

```bash
sh data/intelligence/export-feedback.sh driveratlas-intelligence-intelligence-1 /private/work/feedback.json
```

Keep the exported feedback private. For reproducible driver tests, use the checklist in `BETA.md` and the Driver outcome issue form. Verify the hardware, installed version, use scenario, observations and recovery results before accepting an outcome into the scoring evaluation.

For the homelab deployment, publish the approved review queue from the Docker host using `sh data/intelligence/publish-approved.sh`. It validates the approved reports again and submits them through a temporary isolated authenticated server. Repeated imports reuse the curator IDs, and community reports retain their unverified classification.

### Scoring evaluation

Use the evaluation tool to archive predictions before the test period, then compare them with independently reviewed outcomes for those same drivers and contributors. Keep the prediction and outcome files in the private work directory. Use the stability dimension from the actual assessment, and treat an unavailable score as an abstention. The evaluator excludes unverified, duplicate, mismatched, and pre-prediction outcomes, and reports coverage, descriptive Brier score and observed working rates by score band.

```powershell
python data/intelligence/evaluate.py capture --case-id test-001 --contributor-id REVIEWED-ALIAS --query query.json --assessment assessment.json --predictions data/intelligence/work/predictions.jsonl
python data/intelligence/evaluate.py evaluate --predictions data/intelligence/work/predictions.jsonl --outcomes data/intelligence/work/outcomes.jsonl
```

Each reviewed outcome is a JSONL record with `case_id`, `contributor_id`, `provider`, `driver_version`, `hardware_profile` (vendor and device IDs, subsystem, revision, and OS build), `observed_at` (UTC timestamp), `outcome` (`WorkingNormally` or `ConfirmedDriverProblem`), `verified` (true), and `review_reference`. A reviewer must establish the tested configuration and verify that the observation was made independently of the prediction; the evaluator rejects a different hardware profile. A rollback counts as a confirmed driver problem only if independently attributed to the driver. Unverified feedback remains in the inbox. Calibration metrics require representative real-world outcomes; automated tests use synthetic cases only.

`driveratlas check --json` returns an object with `comparisons` and `warnings`. A device reports `CheckIncomplete` when an update source fails or is skipped and the available results cannot establish that the driver is up to date. An explicit `--offline` check uses only the local Windows Update Agent cache.

Offline reputation uses only assessments saved for the same server and complete request, including the hardware profile. Older cache entries without this information are ignored.

To preview mock intelligence/recommendation UI states during development:

```powershell
cargo run -p driveratlas-desktop -- --demo
```

## Windows beta package

Run `./scripts/package-beta.ps1` on Windows x64 to build the portable desktop and CLI archive and SHA-256 manifests in `dist/`. The manual Windows beta workflow also builds a downloadable artifact from a selected repository revision. See [BETA.md](BETA.md) for the tester guide and release verification procedure.

## License

GNU General Public License v3.0 or later (`GPL-3.0-or-later`). See [LICENSE](LICENSE).

### Private community review dashboard

Run `python data/intelligence/dashboard.py --work data/intelligence/work` and visit `http://127.0.0.1:8791` manually. On the homelab, use an SSH tunnel (`ssh -L 8791:127.0.0.1:8791 docker-host`) to reach the loopback-only dashboard. The queue provides source links, structured hints, possible recurring reports, review decisions and approved JSON exports. Approved reports still use the authenticated advisory importer. A group of matching topics is a review lead; it establishes neither independent reporters nor a verified driver defect. The AMD GPUOpen, Intel IGCIT, Microsoft WSL/PowerToys, DXVK and Dolphin GitHub issue sources use the same bounded collector. Intel Community also exposes a supported latest-topic RSS feed after its platform migration. The old AMD feed redirects, so AMD GPUOpen is the active AMD-owned tracker; Microsoft Q&A discontinued its tag RSS feeds, but Microsoft Learn exposes a search RSS endpoint; the collector accepts only question links on the Microsoft Learn host.

### Gemini-assisted review

The AI reviewer retrieves the original public issue or forum post, sends bounded redacted technical excerpts to Gemini, and creates a separate proposal with the original link. It checks that the suggested driver version and hardware model occur in the retrieved text and validates any draft against the existing review rules. Source retrieval failures and uncertain evidence are surfaced for manual review. Suggested reports never enter the approval export or stability scoring by themselves. The dashboard shows the recommendation, reason, source and proposed JSON, and lets a curator queue a candidate for the next batch. The worker supports GitHub issues and public forum topics, including Microsoft Q&A when the original question body is retrievable. It also triages official vendor excerpts against the retrieved release document; vendor proposals still require separate release and hardware matching verification. Curator decisions can be approved, rejected, or deferred for additional evidence. Oldest candidates are reviewed first unless a curator explicitly queues a candidate.

The worker uses Gemini 3.5 Flash-Lite and the stateless structured-output Interactions API. Start with five candidates every six hours, capped at 20 API requests per UTC day (persisted in the shared work directory). Authentication and quota errors stop the batch. Gemini pricing and free-tier availability depend on the API project; see [model pricing](https://ai.google.dev/gemini-api/docs/models/gemini-3.5-flash-lite) and [API key guidance](https://ai.google.dev/gemini-api/docs/api-key). Free-tier input may be used to improve Google products; the worker sends only selected public technical excerpts, redacts common identifiers, and omits attached logs and contributor records.

Store one restricted Gemini API key on the homelab via a hidden Bash prompt. From PowerShell:

```powershell
ssh -t docker-host 'umask 077; mkdir -p "$HOME/driveratlas-intelligence/ai-secrets"; read -rsp "Gemini API key: " key; printf "\n"; printf "%s" "$key" > "$HOME/driveratlas-intelligence/ai-secrets/gemini-key"; unset key'
```

The key directory is mounted read-only into the reviewer only. The worker waits for a key file and then starts the first bounded review batch. Do not put credentials in the source repository or dashboard. For a manual test with a configured key, run `python data/intelligence/ai_review.py --key-file <path> --limit 1 --interval-minutes 0`.

## Driver workflow and recovery

Driver checks cover vendor-specific PCI, USB, HDAUDIO, Intel audio, HID, SD, and OEM ACPI devices through Windows Update and the Microsoft Update Catalog, with direct Intel and NVIDIA discovery where available. Catalog candidates must match the package details, architecture and installed Windows family/build. NVIDIA model-only matches are cautioned, and Stable/Security exclude beta or unconfirmed release channels. When an Intelligence server is configured, the desktop queries the proposed driver version and presents relevant advisory evidence. The CLI check command accepts `--server` for the same feature. Older exact matching packages are shown for recovery consideration; this alone does not establish their stability. Firmware packages are outside the driver installer.

Downloads validate official HTTPS URLs through redirects, expected SHA-256 when supplied, length, and the Windows Authenticode chain with online revocation checks before publishing a file. Repeated downloads never overwrite different existing content. A computed digest is distinct from a source-published checksum. Verified CAB, EXE and MSI downloads are supported; executable vendor installers are available for manual use, while the controlled installer accepts signed CAB/INF packages only.

The desktop Backup page exports third-party Driver Store packages to a new directory and verifies its SHA-256 inventory. The corresponding CLI commands are `backup` and `restore`. Restore defaults to integrity verification; `--apply` stages the signed INF packages in the Driver Store. This is separate from device installation. Backup and recovery use the Windows PnPUtil and SetupAPI mechanisms, and staging still requires Windows to validate each package's catalog. Backup verification detects modified, missing and extra files.

The desktop Downloads page provides a two-step installation action for a signed CAB associated with a discovered device and exact Windows driver version. The prepare step validates the matching INF and platform, while the explicit install step creates a recovery backup, stages the signed package, rechecks exact hardware compatibility and installs it on the selected device instance. It reports the observed driver version, Windows device health and whether reboot is required. It never automatically reboots or removes driver packages. Vendor EXE/MSI installers are not launched by this workflow.

PowerShell CLI examples (the actual driver operations require an elevated terminal; omit `--apply` to preview installation, rollback and recovery):

```powershell
# Export the third-party Driver Store; --inf oem42.inf exports just one OEM package
 driveratlas backup --out C:\DriverAtlas\backup
 driveratlas restore --backup C:\DriverAtlas\backup
 driveratlas install --device '<exact device instance ID>' --package 'C:\Drivers\driver.cab' --version '32.0.101.9261' --sha256 '<64-digit SHA-256>'
 driveratlas rollback --device '<exact device instance ID>'
 driveratlas recover --device '<exact device instance ID>' --backup 'C:\DriverAtlas\backup' --version '<prior four-part version>'
```

A reviewed plan must be followed by an explicit `--apply` when the user is ready. `recover` checks the entire backup manifest and selects an exact signed previous INF; Windows' native `rollback` selects the retained previous driver. Both safeguard the existing third-party Driver Store before changing the device. Driver operations may require a restart or OEM-supplied packages. The installation and recovery code has been compiled and its non-mutating logic tested, but live device installation, native backup export and restoration require deliberate testing on a suitable Windows machine.

## Driver compatibility regression corpus

The [verified compatibility evidence](data/compatibility/README.md) contains nine source-reviewed Microsoft Update Catalog packages across AMD, Intel, NVIDIA, Realtek, Qualcomm, and MediaTek, with exact hardware and platform scopes. Five downloaded CABs have matching published SHA-256 hashes, valid signatures, and matching signed INF/catalog evidence. The offline provider regression tests use source-derived fixtures to verify discovery, matching, Windows restrictions, and download metadata without touching installed drivers.
