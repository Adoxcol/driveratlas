# AMD Adrenalin 26.11.2 pilot verification

AMD dated its Adrenalin 26.11.2 release notes November 18, 2026. The notes separately list two Windows Driver Store versions. This pilot uses `32.0.32029.2010`, which is the display driver version verified in the INF for the selected board. The source lists one game crash issue as open, and two other issues as fixed. The severity labels reflect the described impact. No independent reproduction is claimed. [AMD release notes](https://www.amd.com/en/resources/support-articles/release-notes/RN-RAD-WIN-26-11-2.html)

## Package verification

- Downloaded the AMD-linked `whql-amd-software-adrenalin-edition-26.11.2-win11-c.exe` (1,759,847,960 bytes) without installing it. Windows reported a valid Authenticode signature from Advanced Micro Devices.
- Package SHA-256 is `D110847BEAC0A0F7356104531EBAE119C0140AB16BBBF0BDF596FBC71A29E36B`.
- Extracted `Packages/Drivers/Display/WT6A_INF/u0206168.inf` and its catalog, `u0206168.cat`. Windows reported the catalog signature as valid from Microsoft Windows Hardware Compatibility Publisher.
- INF SHA-256 is `BD35A83BBCD31355011156F46A473D7B02B200C0F871B233DD6FBF23DAB3FD85`.
- INF `DriverVer` is `11/18/2026, 32.0.32029.2010`. The `ATI.Mfg.NTamd64.10.0.1..19044` section maps `PCI\VEN_1002&DEV_744C&SUBSYS_05061043&REV_C8` to `AMD744C.7`, defined as AMD Radeon RX 7900 XTX.

The scope is limited to that full PCI identifier, including revision C8. The release notes identify RX 7000 cards as affected by the open game issue and the fixed crash when launching applications from a long path. The Smart Access Memory fix is specific to Windows 10. Game/application conditions require user verification.
