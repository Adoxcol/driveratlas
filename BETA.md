# DriverAtlas Windows beta

DriverAtlas is a Windows x64 driver inventory, update comparison, verified download, and advisory tool. This portable beta includes the native desktop application and command-line tool. Extract the ZIP into a writable directory and start `driveratlas-desktop.exe`. The CLI can scan with `driveratlas.exe scan --json`, or compare installed drivers with `driveratlas.exe check`.

The beta archive includes SHA-256 hashes for its contents. Check the separately distributed ZIP checksum before extracting it. Build packages may be unsigned until a signing certificate is configured. Release checksums establish file integrity; driver downloads have their own signature and checksum checks.

## Intelligence

Configure your optional Intelligence server under Settings, then query the Intelligence tab. Vendor advisories are displayed with their original links, applicability, and known or resolved status. A missing stability score indicates that the independent-evidence threshold has not been met. Voluntary feedback is prepared on the installed-driver result and submitted only when the user confirms the payload and destination. An Intelligence server must explicitly enable feedback intake; deployments that lack it will decline the submission.

## Beta validation status

- Automated workspace tests cover matching, downloads, server access, advisory scope, import behavior, and feedback intake.
- Driver installation, Driver Store restoration, and device rollback still need separate-machine validation. Early beta testers should use the scan, compare, download and advisory features first.
- The curation workflow requires human verification of package version and hardware applicability. Production publishes a small batch of vendor advisories.
- Real-world stability calibration is pending reviewed outcomes; the current dataset does not establish broad stability rankings.
- Headless desktop layouts were rendered at 1030×680 (100%), 1440×900 (125%), and 1920×1080 (150%), using light and dark themes, larger text, and simulated update, download, Intelligence and feedback failures. The feedback preview and retry state were corrected. Physical monitors, alternate hardware, and interactive feedback on the hosted service remain beta test items.

## Separate-machine driver installation and recovery checklist

Use a disposable Windows x64 VM with a snapshot or a spare PC with a verified system recovery image. Choose one nonessential device with a working third-party driver and a newer, signed INF package that explicitly supports its hardware IDs and Windows build. Keep the previous package available. Avoid firmware, boot storage, and devices needed to access the test system.

1. Check the downloaded ZIP against its `.sha256` file, extract it, and run `Get-FileHash .\driveratlas.exe -Algorithm SHA256` to compare against `SHA256SUMS.txt`. Open PowerShell as administrator in the extracted folder.
2. Run `.\driveratlas.exe scan --json` and record the exact device instance ID, current version, hardware IDs, and health. Use Device Manager to confirm the baseline.
3. Run the commands below after substituting the actual device ID, signed INF path, and four-part Windows driver versions. The install preview must select the intended hardware and version without changing the installed driver.

   ```powershell
   $device = 'ACTUAL_DEVICE_INSTANCE_ID'
   $old = 'ACTUAL_PREVIOUS_VERSION'
   $new = 'ACTUAL_NEW_VERSION'
   $inf = 'C:\TestDrivers\New\driver.inf'
   $backup = 'C:\DriverAtlasQA\before-update'
   .\driveratlas.exe install --device $device --package $inf --version $new --backup $backup
   .\driveratlas.exe install --device $device --package $inf --version $new --backup $backup --apply
   .\driveratlas.exe restore --backup $backup
   ```

4. If Windows requires a restart, restart and scan again. Verify that the new version is installed, the device remains healthy, and the backup and installation receipt exist. Exercise the device itself to confirm normal operation.
5. Preview and apply Windows rollback, then scan again and verify the previous version and health. If native rollback is unavailable, record that result and use verified-backup recovery instead.

   ```powershell
   .\driveratlas.exe rollback --device $device
   .\driveratlas.exe rollback --device $device --apply
   ```

6. With the new driver installed again (use a fresh backup directory), preview and apply recovery of the previous package from the original backup. Verify the result after any required restart. `restore --apply` only stages backup packages in the Driver Store, so use `recover` to restore a particular device.

   ```powershell
   .\driveratlas.exe recover --device $device --backup $backup --version $old
   .\driveratlas.exe recover --device $device --backup $backup --version $old --safeguard C:\DriverAtlasQA\before-recovery --apply
   ```

7. Confirm a wrong expected version or unrelated INF is rejected in preview. Copy the backup to a separate test directory, alter a file in that copy, and confirm that `restore --backup <copied-directory>` refuses it. Keep the original backup intact.

## Reporting beta results

Open an issue in the project repository with the beta version, Windows build, device model and hardware ID, previous and new driver versions, the official download source, the steps tried, and the observed outcome. Include whether a restart was required, whether recovery restored the expected version, and any error messages. Remove device instance IDs, serial numbers, usernames, personal paths, and private logs from publicly shared reports. A successful installation is useful feedback even if no issue occurs.

## Operator release procedure

Run `scripts/package-beta.ps1` on Windows x64, verify the archive and extracted checksums, run the CLI scan, and test the desktop scan, comparison, download verification, Intelligence and feedback flows using a staging server. Distribute the ZIP, checksum, this beta guide and the corresponding source revision. Configure code signing before presenting the build as signed. The repository and package may be kept private for an invited test cohort until the release owner chooses public distribution.

## Signed update preparation

Once a trusted Windows code-signing certificate with its private key is installed in the current user's certificate store, pass `-SigningThumbprint` and `-TimestampServer` (the provider's HTTPS timestamp service) to `scripts/package-beta.ps1`. Executables and the update-check script are signed before calculating archive checksums. Use `scripts/publish-update-manifest.ps1` to sign the exact version, archive URL and SHA-256 in an Authenticode-signed data file. Publish the archive and signed manifest to a direct HTTPS endpoint.

The included `check-update.ps1` derives the expected signer from the installed, signed CLI. It validates the manifest before reading it and can stage a newer archive after checking its checksum, expected file structure, and executable signatures. Run it with `-ManifestUrl`, `-InstalledCli` and `-InstalledVersion`; add `-Stage` to download and verify the update. This staging workflow preserves the running installation; automatic installation and certificate rotation need an end-to-end signed-release test before rollout. Unsigned beta builds cannot establish a trusted update signer.
