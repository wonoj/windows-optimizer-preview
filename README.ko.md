# Windows Optimizer v0.2.1-rc.2 실험적 사전 공개판

[English](README.md)

Windows x64에서 로컬 성능·저장 공간을 진단하는 실험판입니다. CPU, 메모리,
디스크 관측값과 근거를 보여 주고 별도의 스캔 구간을 비교합니다.
실제 PC의 성능 향상을 보장하지 않습니다.

## 설치 및 실행

1. Microsoft의 [.NET 10 Desktop Runtime x64](https://dotnet.microsoft.com/en-us/download/dotnet/10.0)
   10.0.16 이상 지원 중인 .NET 10 패치를 설치합니다.
2. 릴리스에서 Windows x64 ZIP과 SHA256SUMS를 받습니다.
   `Get-FileHash .\windows-optimizer-0.2.1-rc.2-win-x64.zip -Algorithm SHA256`으로 ZIP을 확인합니다.
3. ZIP 전체를 로컬 폴더에 풉니다. SHA256SUMS와 EXE 해시를 비교한 뒤 표준 사용자로
   WindowsOptimizer.exe를 실행합니다. 별도 EXE는 검증용으로도 제공됩니다.
   실행할 때는 동반 DLL이 포함된 ZIP을 사용합니다.
4. 스캔 결과를 검토합니다. 성능을 비교하려면 기준 스캔을 지정하고 같은 작업을 반복한 뒤 다시 스캔합니다.

실행 파일은 서명되지 않았습니다. Windows 보안 기능은 활성화 상태로 유지하세요.
조직에서 미서명 소프트웨어를 차단하면 해당 조직의 승인 절차를 따르세요.

## 정리 범위와 알려진 제한

정리 기능은 검증 대상인 Windows Server 2025 Datacenter x64 빌드 26100의 표준 사용자와
검증된 로컬 NTFS 경로에서만 허용됩니다. 환경을 확인할 수 없으면 읽기 전용으로 동작합니다.
허용 대상은 앱 전용 임시 레코드와 기본 Downloads의 제한된 중복 ZIP입니다.
중복 ZIP은 별도로 보존할 원본, 일치하는 SHA-256과 크기, 서로 다른 파일 ID가 필요합니다.
격리와 복구는 각각 승인해야 합니다. 격리된 중복 ZIP을 영구 제거하려면 별도 승인 후 원본을
다시 검증합니다. 브라우저 캐시와 일반 사용자 파일은 정리 대상에서 제외됩니다.

Windows 11 x64 실제 실행과 실제 전원 차단 후 복구는 미검증입니다. Windows 11 수동
테스트는 이 실험판의 필수 조건이 아닙니다. 격리 용량, 실제 여유 공간 변화,
시스템 성능 변화는 별개입니다.

[릴리스 노트](RELEASE_NOTES.md) · [테스트 및 보안 보고서](TEST_REPORT.md) ·
[출시 판정](RELEASE_CANDIDATE.md) · [라이선스](LICENSE)
