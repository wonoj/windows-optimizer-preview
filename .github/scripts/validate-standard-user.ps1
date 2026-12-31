$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
    throw 'This script creates a disposable account on a GitHub-hosted runner only.'
}

$fixture = $env:OPTIMIZER_NTFS_TEMP
if ($fixture -cne (Join-Path "$env:SystemDrive\" "optimizer-ci-$env:GITHUB_RUN_ID-$env:GITHUB_RUN_ATTEMPT")) {
    throw 'Unexpected staging directory.'
}

function Invoke-StandardProcess {
    param([string]$Executable, [string]$Argument, [switch]$CaptureOutput)

    $start = [Diagnostics.ProcessStartInfo]::new($Executable)
    $start.WorkingDirectory = Split-Path -Parent $Executable
    $start.ArgumentList.Add($Argument)
    $start.UseShellExecute = $false
    $start.UserName = $account.Name
    $start.Domain = $env:COMPUTERNAME
    $start.Password = $password
    $start.LoadUserProfile = $true
    $start.RedirectStandardOutput = $CaptureOutput
    $start.RedirectStandardError = $CaptureOutput
    $process = [Diagnostics.Process]::Start($start)
    try {
        if ($CaptureOutput) {
            $stdout = $process.StandardOutput.ReadToEndAsync()
            $stderr = $process.StandardError.ReadToEndAsync()
        }
        $timer = [Diagnostics.Stopwatch]::StartNew()
        $peak = 0L
        $cpu = 'unavailable'
        while (-not $process.WaitForExit(200)) {
            if ($timer.Elapsed.TotalSeconds -ge 75) {
                if (-not $process.HasExited) { $process.Kill($true) }
                throw "$Argument timed out."
            }
            try {
                $process.Refresh()
                $peak = [Math]::Max($peak, $process.PeakWorkingSet64)
                $cpu = [Math]::Round($process.TotalProcessorTime.TotalMilliseconds, 1)
            } catch [InvalidOperationException] {
                if (-not $process.HasExited) { throw }
            } catch [ComponentModel.Win32Exception] {
                # The service can deny access to resource samples across accounts.
            }
        }
        if ($CaptureOutput) {
            $stdout.GetAwaiter().GetResult()
            $stderr.GetAwaiter().GetResult()
        }
        "$Argument exit=$($process.ExitCode) elapsed_ms=$($timer.ElapsedMilliseconds) sampled_cpu_ms=$cpu sampled_peak_working_set_bytes=$peak"
        if ($process.ExitCode -ne 0) { throw "$Argument failed with exit code $($process.ExitCode)." }
    } finally {
        $process.Dispose()
    }
}

Copy-Item -Recurse tests/Optimizer.Tests/bin/Release/net10.0-windows (Join-Path $fixture 'tests')
Copy-Item -Recurse out/win-x64 (Join-Path $fixture 'app')
$password = ConvertTo-SecureString ("T9!" + [Guid]::NewGuid().ToString('N')) -AsPlainText -Force
$account = $null
try {
    $name = 'opt-ci-' + [Guid]::NewGuid().ToString('N').Substring(0, 10)
    $account = New-LocalUser -Name $name -Password $password -Description 'Disposable Windows Optimizer CI'
    $users = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')
    if (-not (Get-LocalGroupMember -SID $users | Where-Object SID -eq $account.SID)) {
        Add-LocalGroupMember -SID $users -Member $account
    }
    & icacls.exe $fixture /grant "*$($account.SID.Value):(OI)(CI)(RX)" | Out-Null
    Invoke-StandardProcess (Join-Path $fixture 'tests/Optimizer.Tests.exe') '--native-protection' -CaptureOutput
    $exe = Join-Path $fixture 'app/WindowsOptimizer.exe'
    Invoke-StandardProcess $exe '--smoke-metrics'
    Invoke-StandardProcess $exe '--smoke-ui'
} finally {
    if ($null -ne $account) { Remove-LocalUser -SID $account.SID }
    $password.Dispose()
}
