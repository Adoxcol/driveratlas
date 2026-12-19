# DriverAtlas Windows beta

DriverAtlas is a Windows x64 driver inventory, update comparison, verified download, and advisory tool. This portable beta includes the native desktop application and command-line tool. Extract the ZIP into a writable directory and start `driveratlas-desktop.exe`. The CLI can scan with `driveratlas.exe scan --json`, or compare installed drivers with `driveratlas.exe check`.

The beta archive includes SHA-256 hashes for its contents. Check the separately distributed ZIP checksum before extracting it. Build packages may be unsigned until a signing certificate is configured. Release checksums establish file integrity; driver downloads have their own signature and checksum checks.

## Intelligence

Configure your optional Intelligence server under Settings, then query the Intelligence tab. Vendor advisories are displayed with their original links, applicability, and known or resolved status. A missing stability score indicates that the independent-evidence threshold has not been met. Voluntary feedback is prepared on the installed-driver result and submitted only when the user confirms the payload and destination. An Intelligence server must explicitly enable feedback intake; deployments that lack it will decline the submission.

## Beta validation status

- Automated workspace tests cover matching, downloads, server access, advisory scope, import behavior, and feedback intake.
- The curation workflow requires human verification of package version and hardware applicability. Production publishes a small batch of vendor advisories.
- Real-world stability calibration is pending reviewed outcomes; the current dataset does not establish broad stability rankings.
- Desktop feedback visual validation and broad Windows hardware coverage remain beta test items.

## Operator release procedure

Run `scripts/package-beta.ps1` on Windows x64, verify the archive and extracted checksums, run the CLI scan, and test the desktop scan, comparison, download verification, Intelligence and feedback flows using a staging server. Distribute the ZIP, checksum, this beta guide and the corresponding source revision. Configure code signing before presenting the build as signed. The repository and package may be kept private for an invited test cohort until the release owner chooses public distribution.
