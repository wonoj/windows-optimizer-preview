# Test and security verification

## Preserved qualification evidence

The preceding Windows Server 2025 x64 standard-user NTFS qualification passed
36/36 regressions, T05 scratch and duplicate ZIP safety, native diagnostics and
WPF smoke. The duplicate ZIP fixture recorded 528,384 bytes of removed
allocation and 524,288 bytes of volume free-space increase. They are distinct
fixture measurements. Native app performance was observed without a causal
system speedup claim.

## Experimental packaging gate

Local Windows x64 cross-build passed with .NET SDK 10.0.405. Portable regression
passed 37/37, including the original 36 and an added OS/SKU/architecture
deny-policy case. Syntax and PE32+ x64 checks passed. The final Windows native requalification and package privacy audit passed. This source adds only an environment gate at
the WPF and native store boundaries. Windows client, other builds, unknown
product types, and x64 emulation on Arm64 are rejected for mutation. Runtime
policy is based on OS product and architecture, not environment variables or
command-line overrides. Directory, privilege, ownership, approval, file
identity and journal checks still apply inside the store.

The source-security scan checked five local private refs and 175 reachable
unique blobs, three prior ZIPs and the available local runner log against
standard credential signatures. No matches were found. This is a targeted
scan, not a full vulnerability audit. Raw private CI metadata was excluded
regardless of scan results. The public staging tree was separately checked
for private paths, repository references and the same credential signatures.

This repository is a clean product snapshot. Historical Git objects, personal
commit metadata, internal records, raw CI logs and unrelated build artifacts
are excluded. The framework-dependent application declares no external
NuGet dependencies. Third-party notices accompany the package. The apphost is
unsigned and the Microsoft x64 Desktop Runtime is separately installed.

Windows 11 x64 actual execution and actual power-loss recovery are NOT VERIFIED.
No Windows PC/VM manual test is required for an experimental release.

## Experimental release package verification

Build source: `608addd9be158297f1667742a46c997771968e74`. The following
documentation-only commit records the result without changing the build inputs.
The standard Windows runner used Windows Server 2025 Datacenter x64 build 26100,
a disposable standard user and local NTFS. The first native run passed, but
DLLs contained a private runner path. The release build disabled debug records
and mapped source paths. A second native run passed before the final ZIP was selected.

| Check | Result |
|---|---|
| Native SDK/build, GUI and analysis | PASS. Zero compiler errors, 37/37 regressions, native metrics and WPF smoke exited 0. |
| Cleanup environment policy | PASS. Added tests reject client, unknown or changed builds, and x64 emulation; server qualification passed. |
| Existing T05 and Downloads | PASS. Approval, restore collision, protected metadata, stale original, and forced-interruption cases passed. |
| Storage and performance | Fixture removed 528,384 allocated bytes and showed a 524,288-byte free-space increase. Preview 12.3 ms and removal 11.0 ms in this run. No system speedup claim. |
| Artifact integrity | PASS. Verified source receipt, outer CI artifact SHA-256, inner ZIP CRC, standalone EXE equality, both SHA-256 values and PE32+ x64. |
| Package privacy | PASS. Ten allowlisted files; no PDBs. No checked private-runner, personal path, private repo URL or credential signatures in the release files. |
| Cost | Free standard GitHub runner and repository features only; overage protection required. |
| Windows 11 x64 and actual power loss | NOT VERIFIED. Neither is a gate for this experimental publication. |

- Windows x64 ZIP SHA-256: `be2516b9edc9a20d324e14c728698d8407262e3a1435cb098271fff56e7a5cf9`
- WindowsOptimizer.exe SHA-256: `c323d511f5b21cc0a760e82c15dbbd1136ab036b4796ab79d6de9daff70a4780`
