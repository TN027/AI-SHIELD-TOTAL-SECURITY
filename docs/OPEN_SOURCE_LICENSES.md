# Open-Source Licenses & Redistribution Notes

See root [LICENSE](../LICENSE) and [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).

## Key Redistribution Requirements

- **ClamAV (GPL-2.0):** When bundling `clamscan.exe` and `freshclam.exe` inside `AIShieldSetup.exe`, include the upstream GPL-2.0 license text from the downloaded archive, retain copyright notices, and point users to the exact matching release tag at `https://github.com/Cisco-Talos/clamav/releases`. AI Shield Total Security invokes ClamAV strictly as an external process.
- **YARA (BSD-3-Clause):** Local binary rule matcher only (zero web API calls). Retain upstream copyright notice, license conditions, and disclaimer in `licenses/` (upstream release repo: `https://github.com/VirusTotal/yara/releases`).
- **NuGet Packages:** Full package inventory and SHA-512 digests are emitted in `artifacts/sbom.json`.
