# Windows Optimizer v0.2.1-rc.2 Experimental Pre-release

[한국어](README.ko.md)

Windows Optimizer is an offline Windows x64 performance and storage diagnostics
preview. It samples resource use, shows evidence and uncertainty, reviews
protected and candidate cache entries, and compares separate scan windows.
There is no guarantee of improved performance.

## Install and run

1. Install Microsoft [.NET 10 Desktop Runtime x64](https://dotnet.microsoft.com/en-us/download/dotnet/10.0),
   version 10.0.16 or a later supported .NET 10 patch.
2. Download the Windows x64 ZIP and SHA256SUMS from the release. Compare the
   ZIP hash using `Get-FileHash .\windows-optimizer-0.2.1-rc.2-win-x64.zip -Algorithm SHA256`.
3. Extract the entire ZIP into a local directory. Compare the extracted
   WindowsOptimizer.exe hash with SHA256SUMS, then run the EXE as a standard
   user. The standalone EXE asset is also provided for verification; use the
   full ZIP to run the application with its companion DLLs.
4. Run a scan and review the findings. For performance comparisons, mark a
   baseline and repeat the same workload before the next scan.

The executable is unsigned. Keep Windows security protections enabled. If
your organization blocks unsigned software, follow its normal approval process.

## Cleanup and environment limits

The Windows application permits cleanup only for the qualified x64 Windows
Server 2025 Datacenter product (build 26100), a non-Administrators user, and the
verified local NTFS scope. Other environment checks fail closed to read-only.
Only exact application scratch records and narrowly verified duplicate ZIP
copies in default Downloads are eligible. A duplicate requires a separately
retained file, matching SHA-256 and length, and independent file identities.
Quarantine and restore require confirmation. Permanent removal is available
only for a separately approved quarantined duplicate after the retained
original is reverified. Browser caches and general user files are excluded.

Windows 11 x64 actual execution and recovery after actual power loss are
unverified. Windows 11 manual testing is optional for this experimental
release. Quarantine preserves the allocated file. Removed allocation,
observed volume free-space change and system performance are distinct values.

[Release notes](RELEASE_NOTES.md) · [Test and security report](TEST_REPORT.md) ·
[Release decision](RELEASE_CANDIDATE.md) · [License](LICENSE) ·
[Third-party notices](THIRD_PARTY_NOTICES.md)
