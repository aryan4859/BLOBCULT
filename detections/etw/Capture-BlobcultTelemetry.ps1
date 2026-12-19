<#
.SYNOPSIS
    Lab ETW sensor for the BLOBCULT -t loader: catches a thread whose entry
    point is not backed by any loaded PE image (CreateThread into unbacked memory).

.DESCRIPTION
    Captures Microsoft-Windows-Kernel-Process (GUID
    {22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}) events ProcessStart(1),
    ThreadStart(3) and ImageLoad(5) with an elevated logman ETW session,
    runs blobcult.exe on a fresh, harmless 1-byte return stub (0xC3) through
    -t, stops the trace, converts the ETL with tracerpt, and checks each
    ThreadStart Win32StartAddr against the process's ImageLoad ranges.

    This is the lab-accessible behavioral sensor. It uses an ordinary
    Administrator ETW session (no PPL/EDR needed) and catches the
    CreateThread(pExec) stage of the loader. The preceding VirtualAlloc RW ->
    VirtualProtect RX flip is carried by Microsoft-Windows-Threat-Intelligence
    (ETW-TI) Event IDs 6/7, which only a PPL anti-malware consumer may
    subscribe to; see detections/sigma/win_etwti_local_rw_to_rx_flip.yml and
    detections/README.md.

    Exit codes:
      0  sensor fired - an unbacked thread entry was observed
      1  capture succeeded, but no unbacked thread entry was observed
      2  setup, privilege, capture or analysis error

    Requires: elevated PowerShell (Administrator), blobcult.exe, tracerpt.exe.
    Lab use only. Run in an isolated VM with a snapshot.
#>
[CmdletBinding()]
param(
    [string]$BlobcultPath,
    [string]$WorkDir,
    [switch]$KeepArtifacts,
    [switch]$SelfTest
)

$ErrorActionPreference = 'Stop'

function Fail {
    param([string]$Message)
    [Console]::Error.WriteLine("[!] $Message")
    exit 2
}

function Convert-ToUInt64 {
    param([object]$Value)
    if ($null -eq $Value) { return $null }
    $text = ([string]$Value).Trim()
    if ($text -eq '') { return $null }
    try {
        if ($text -match '^0[xX]([0-9a-fA-F]+)') {
            return [Convert]::ToUInt64($Matches[1], 16)
        }
        if ($text -match '^([0-9]+)') {
            return [Convert]::ToUInt64($Matches[1], 10)
        }
    } catch {
        return $null
    }
    return $null
}

function Get-EventDataMap {
    param([System.Diagnostics.Eventing.Reader.EventLogRecord]$Record)
    $map = @{}
    try {
        $xml = [xml]$Record.ToXml()
    } catch {
        return $map
    }
    if ($null -eq $xml.Event.EventData) { return $map }
    foreach ($node in @($xml.Event.EventData.Data)) {
        if ($null -ne $node -and $null -ne $node.Name -and [string]$node.Name -ne '') {
            $map[[string]$node.Name] = [string]$node.InnerText
        }
    }
    return $map
}

function Get-DataValue {
    param([hashtable]$Map, [string]$Key)
    if ($null -ne $Map -and $Map.ContainsKey($Key)) { return $Map[$Key] }
    return $null
}

function Find-ImageForAddress {
    param([uint64]$Address, [object[]]$Images)
    foreach ($img in @($Images)) {
        if ($null -eq $img) { continue }
        $base = [uint64]$img.Base
        $size = [uint64]$img.Size
        if ($size -eq 0) { continue }
        $end = $base + $size
        if ($Address -ge $base -and $Address -lt $end) {
            return [string]$img.Name
        }
    }
    return $null
}

if ($SelfTest) {
    $images = @(
        [pscustomobject]@{ Base = [uint64]0x7FF600000000; Size = [uint64]0x12000;  Name = 'blobcult.exe' },
        [pscustomobject]@{ Base = [uint64]0x7FF610000000; Size = [uint64]0x1F0000; Name = 'ntdll.dll' }
    )
    $inside  = Find-ImageForAddress -Address ([uint64]0x7FF600001234) -Images $images
    $outside = Find-ImageForAddress -Address ([uint64]0x1D4A2B00000)  -Images $images
    if ($inside -ne 'blobcult.exe' -or $null -ne $outside) {
        Fail 'SelfTest failed: address-range logic returned an unexpected result.'
    }
    Write-Host "[SelfTest] address-range logic OK (image-backed=$inside, unbacked=<none>)"
    exit 0
}

if (-not $BlobcultPath) {
    $repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $candidates = @(
        (Join-Path $repoRoot 'blobcult.exe'),
        (Join-Path $repoRoot 'demo\blobcult.exe')
    )
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate) {
            $BlobcultPath = $candidate
            break
        }
    }
}
if (-not $BlobcultPath -or -not (Test-Path -LiteralPath $BlobcultPath)) {
    Fail 'blobcult.exe not found. Build it first or pass -BlobcultPath <path>.'
}
$BlobcultPath = (Resolve-Path -LiteralPath $BlobcultPath).Path

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Fail 'This capture needs an elevated PowerShell (Run as Administrator) to start an ETW kernel session.'
}

if (-not $WorkDir) {
    $WorkDir = Join-Path $env:TEMP ('blobcult-etw-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
}
try {
    New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
    $WorkDir = (Resolve-Path -LiteralPath $WorkDir).Path
} catch {
    Fail ("Could not create work directory '{0}': {1}" -f $WorkDir, $_.Exception.Message)
}

$etlPath    = Join-Path $WorkDir 'kernel-process.etl'
$evtxPath   = Join-Path $WorkDir 'kernel-process.evtx'
$retBin     = Join-Path $WorkDir 'ret.bin'
$retEnc     = Join-Path $WorkDir 'ret_enc.bin'
$stdoutPath = Join-Path $WorkDir 'loader.stdout.txt'
$stderrPath = Join-Path $WorkDir 'loader.stderr.txt'

$sessionName  = 'BcLab-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
$providerGuid = '{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}'   # Microsoft-Windows-Kernel-Process
$keywords     = '0x70'                                      # 0x10 Process | 0x20 Thread | 0x40 Image
$level        = '5'                                         # include Informational(4) and Verbose(5)

$traceStarted = $false
$loaderPid    = $null
$captureError = $null

try {
    & logman.exe start $sessionName -p $providerGuid $keywords $level -o $etlPath -ets | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw ("logman could not start the ETW session (exit {0}). Run this script elevated." -f $LASTEXITCODE)
    }
    $traceStarted = $true
    Start-Sleep -Milliseconds 200

    # Benign 1-byte x64/x86 payload: ret (0xC3). No real shellcode is needed
    # to produce the loader's allocation/protection/thread-start telemetry.
    [IO.File]::WriteAllBytes($retBin, [byte[]]@(0xC3))

    $argLine = 'gen-32 "{0}" "{1}" -q -t' -f $retBin, $retEnc
    $proc = Start-Process -FilePath $BlobcultPath -ArgumentList $argLine `
                          -WorkingDirectory $WorkDir -PassThru -Wait -WindowStyle Hidden `
                          -RedirectStandardOutput $stdoutPath -RedirectStandardError $stderrPath
    $loaderPid = [uint64]$proc.Id
    if ($proc.ExitCode -ne 0) {
        $errText = ''
        if (Test-Path -LiteralPath $stderrPath) {
            $errText = (Get-Content -Raw -LiteralPath $stderrPath).Trim()
        }
        throw ("blobcult -t exited with code {0}. stderr: {1}" -f $proc.ExitCode, $errText)
    }
} catch {
    $captureError = $_.Exception.Message
} finally {
    if ($traceStarted) {
        & logman.exe stop $sessionName -ets | Out-Null
    }
}

if ($captureError) {
    Fail $captureError
}
if (-not (Test-Path -LiteralPath $etlPath)) {
    Fail ("ETW trace file was not created: {0}" -f $etlPath)
}

& tracerpt.exe $etlPath -of EVTX -o $evtxPath -lr -y | Out-Null
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $evtxPath)) {
    Fail ("tracerpt could not convert '{0}' to EVTX (exit {1})." -f $etlPath, $LASTEXITCODE)
}

try {
    $allRecords = @(Get-WinEvent -Path $evtxPath -ErrorAction Stop)
} catch {
    Fail ("Could not read converted events from '{0}': {1}" -f $evtxPath, $_.Exception.Message)
}

$processEvents = @()
foreach ($record in $allRecords) {
    if ($record.ProviderName -ne 'Microsoft-Windows-Kernel-Process') { continue }
    if (@(1, 3, 5) -notcontains $record.Id) { continue }
    $processEvents += [pscustomobject]@{
        Id   = [int]$record.Id
        Data = Get-EventDataMap -Record $record
    }
}

$imageRanges = @()
foreach ($entry in $processEvents) {
    if ($entry.Id -ne 5) { continue }
    $eventPid = Convert-ToUInt64 (Get-DataValue $entry.Data 'ProcessID')
    if ($eventPid -ne $loaderPid) { continue }
    $base = Convert-ToUInt64 (Get-DataValue $entry.Data 'ImageBase')
    $size = Convert-ToUInt64 (Get-DataValue $entry.Data 'ImageSize')
    if ($null -eq $base -or $null -eq $size -or $size -eq 0) { continue }
    $imageRanges += [pscustomobject]@{
        Base = $base
        Size = $size
        Name = [string](Get-DataValue $entry.Data 'ImageName')
    }
}

$threadEntries = @()
foreach ($entry in $processEvents) {
    if ($entry.Id -ne 3) { continue }
    $eventPid = Convert-ToUInt64 (Get-DataValue $entry.Data 'ProcessID')
    if ($eventPid -ne $loaderPid) { continue }
    $tid       = Convert-ToUInt64 (Get-DataValue $entry.Data 'ThreadID')
    $startAddr = Convert-ToUInt64 (Get-DataValue $entry.Data 'StartAddr')
    $win32Addr = Convert-ToUInt64 (Get-DataValue $entry.Data 'Win32StartAddr')
    if ($null -eq $win32Addr -or $win32Addr -eq 0) { $win32Addr = $startAddr }
    if ($null -eq $win32Addr -or $win32Addr -eq 0) { continue }
    $image = Find-ImageForAddress -Address $win32Addr -Images $imageRanges
    $threadEntries += [pscustomobject]@{
        ThreadID      = $tid
        StartAddr     = $startAddr
        Win32StartAddr = $win32Addr
        Image         = $image
    }
}

$processStarts = @($processEvents | Where-Object {
    $_.Id -eq 1 -and (Convert-ToUInt64 (Get-DataValue $_.Data 'ProcessID')) -eq $loaderPid
})
$unbacked = @($threadEntries | Where-Object { $null -eq $_.Image })

Write-Host ''
Write-Host '=== BLOBCULT -t ETW check (Microsoft-Windows-Kernel-Process) ===' -ForegroundColor Cyan
Write-Host ("[*] Loader PID {0}: {1} ProcessStart, {2} ThreadStart, {3} ImageLoad event(s) captured." -f `
    $loaderPid, $processStarts.Count, $threadEntries.Count, $imageRanges.Count)
Write-Host ("[*] Loaded image ranges recorded for PID {0}: {1}" -f $loaderPid, $imageRanges.Count)

foreach ($thread in $threadEntries) {
    $addrText = '0x{0:X}' -f $thread.Win32StartAddr
    if ($null -ne $thread.Image) {
        Write-Host ("[ ] Thread {0}: Win32StartAddr {1} -> {2} (image-backed)" -f $thread.ThreadID, $addrText, $thread.Image)
    } else {
        Write-Host ("[!] Thread {0}: Win32StartAddr {1} -> NOT inside any loaded image (unbacked memory)" -f $thread.ThreadID, $addrText) -ForegroundColor Yellow
    }
}

if ($unbacked.Count -gt 0) {
    Write-Host ''
    Write-Host ("[+] DETECTED: {0} thread(s) started at an unbacked address. The -t loader's CreateThread(pExec) is visible." -f $unbacked.Count) -ForegroundColor Yellow
    Write-Host '[*] The preceding VirtualAlloc RW -> VirtualProtect RX flip is in ETW-TI (PPL-gated); see detections/sigma/.'
    $exitCode = 0
} else {
    Write-Host ''
    Write-Host '[-] No unbacked thread entry observed in this capture.'
    $exitCode = 1
}

if ($KeepArtifacts) {
    Write-Host ("[*] Kept capture artifacts in: {0}" -f $WorkDir)
} else {
    Remove-Item -LiteralPath $WorkDir -Recurse -Force -ErrorAction SilentlyContinue
}

exit $exitCode
