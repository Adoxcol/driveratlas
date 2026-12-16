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

Measured on Windows 11 Pro 26H2 (Build 26300.10251, x86_64, `Micro-Star International Co., Ltd. X670E GAMING PLUS WIFI (MS-7E16)`), `cargo build --release --workspace` (`opt-level = "s"`, thin LTO, stripped):

| Metric | Target | Measured Result |
|---|---|---|
| Hardware scan latency (240 devices, incl. catalog/Authenticode verification) | < 3,000 ms | **363 ms min / 381 ms median / 401 ms max** |
| CLI process private memory (`driveratlas.exe bench`) | — | **4.73 MB** |
| `driveratlas.exe` release binary size | < 25 MB | **1.68 MB** (1,763,328 bytes) |
| `driveratlas-desktop.exe` release binary size | < 25 MB | **8.16 MB** (8,557,568 bytes) |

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
