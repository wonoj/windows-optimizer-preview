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
deny-policy case. Syntax and PE32+ x64 checks passed. Native requalification of
the experimental build is pending. This source adds only an environment gate at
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
