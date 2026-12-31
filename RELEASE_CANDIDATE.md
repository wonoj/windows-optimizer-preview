# v0.2.1-rc.2 release decision

- Experimental Release Readiness: BLOCKED pending native test and final package verification.
- General availability: BLOCKED. Windows 11 x64 actual execution and actual power-loss recovery remain unverified.
- Additional paid services: none intended. Verify account billing after the qualification run.

| Phase | Step | Status |
|---|---|---|
| 0 | S00 | PASS. Preserved original checkout and previously verified artifacts. |
| 1 | S01 | PASS. OS, architecture and SDK sources checked. |
| 1 | S02 | PASS. Independent product implementation and notices reviewed. |
| 1 | S03 | PASS for documented product scope. Competitive performance is unverified. |
| 2 | S04 | PASS. Experimental scope limited; default scan read-only. |
| 2 | S05 | PASS for SDK and prior Windows qualification. New package gate open. |
| 2 | S06 | PASS for reviewed deny-by-default rules. |
| 3 | S07 | PASS. Product source and test fixtures prepared. |
| 3 | S08 | PASS on previously verified Windows Server runner. |
| 3 | S09 | PASS. Evidence-based diagnostics regression. |
| 3 | S10 | PARTIAL PASS. Supported rules tested; general Windows 11 discovery unverified. |
| 4 | S11 | PASS. Immutable approval and candidate plan. |
| 4 | S12 | PASS on prior native T05; public environment gate needs a native rerun. |
| 4 | S13 | PASS for prior NTFS fixture and capacity measurements. |
| 5 | S14 | PARTIAL PASS. Prior WPF smoke passed. Accessibility and Windows client unverified. |
| 5 | S15 | PASS for measured fixtures. No claimed speedup. |
| 6 | S16 | PASS for baseline 36/36. Experimental regression evidence pending. |
| 6 | S17 | PARTIAL PASS for Server x64. Windows 11 x64 unverified. |
| 6 | S18 | PENDING. Native verification of the gated experimental build. |
| 7 | S19 | PENDING. Final package, release asset hashes and source provenance. |
| 7 | S20 | BLOCKED pending experimental verification and publication. |
| 8 | S21 | DEFERRED. Post-release maintenance. |
