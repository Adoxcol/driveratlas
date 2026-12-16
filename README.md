# DriverAtlas

**The right driver. Not just the latest.**

DriverAtlas is an open-source, lightweight, native Rust Windows driver manager designed to detect hardware natively via Windows APIs, inspect installed drivers, and (in upcoming phases) surface community-verified driver stability, security, and hardware-specific compatibility recommendations.

## Status: Phase 1 — Native Rust MVP

Implemented in Phase 1:
- **Native Windows Hardware & Driver Engine (`driveratlas-win-hw`)**: Enumerates present devices via `CfgMgr32` (`CM_Get_Device_ID_ListW`, `CM_Get_DevNode_PropertyW`), reads SMBIOS OEM/motherboard identity via `GetSystemFirmwareTable`, inspects Windows build & HVCI state, classifies Inbox vs. OEM DCH vs. Generic DCH packages, and checks driver catalog/Authenticode signing status.
- **Core Domain & Matching (`driveratlas-core`)**: 4-part Windows `DriverVersion` parsing/comparison/vendor formatting, PCI/USB/HDAUDIO/ACPI Hardware ID parser, and PnP hardware/compatible ID rank matching.
- **Local SQLite Cache (`driveratlas-storage`)**: WAL-mode SQLite persistence for scan snapshots and preferences.
- **CLI (`driveratlas-cli`)**: `scan`, `info`, `history`, and `bench` commands.
- **Native Desktop GUI (`driveratlas-desktop`)**: Slint Material Theme UI (Light & Dark) with software-renderer fallback (works even on Microsoft Basic Display Adapter).

## Benchmarks

*Benchmarks will be recorded here after Phase 1 verification.*

## Building & Running

```powershell
cargo test --workspace
cargo run -p driveratlas-cli -- info
cargo run -p driveratlas-cli -- scan --save
cargo run -p driveratlas-cli -- bench --iterations 5
cargo run -p driveratlas-desktop
```

To preview mock intelligence/recommendation UI states during development:

```powershell
cargo run -p driveratlas-desktop -- --demo
```

## License

GNU General Public License v3.0 or later (`GPL-3.0-or-later`). See [LICENSE](LICENSE).
