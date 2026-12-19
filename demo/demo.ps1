<#
  BLOBCULT scantime-evasion demo  --  LAB USE ONLY

  Run this ONLY inside an isolated VM you own, with a snapshot taken first.
  It demonstrates, using the harmless industry-standard EICAR test file:

     normal file   -> flagged by AV (static signature)
     BLOBCULT file -> NOT flagged on disk (signature scrambled by XOR)

  EICAR is NOT malware and NOT shellcode. It is the standard AV *test* string
  (see https://www.eicar.org). It proves the static-signature point without any
  real payload. The *behavioral* half can also be demonstrated with a harmless
  1-byte ret stub (0xC3): see docs/02-loader-and-wx.md and
  detections/etw/Capture-BlobcultTelemetry.ps1.

  Requires: blobcult.exe in the same folder. Admin shell. Defender Tamper
  Protection OFF (Settings > Virus & threat protection) so the script can put
  Defender into offline / no-submit mode. ClamAV is used instead if present.
#>

$ErrorActionPreference = 'Stop'
$here    = Split-Path -Parent $MyInvocation.MyCommand.Path
$blob    = Join-Path $here 'blobcult.exe'
$normal  = Join-Path $here 'eicar_normal.bin'
$encout  = Join-Path $here 'eicar_blobcult.bin'

if (-not (Test-Path $blob)) { throw "blobcult.exe not found next to this script ($blob)" }

function Scan([string]$path) {
    # Prefer ClamAV (local, never uploads, never auto-deletes).
    $clam = Get-Command clamscan -ErrorAction SilentlyContinue
    if ($clam) {
        $out = & clamscan --no-summary $path 2>&1 | Out-String
        $hit = $out -match 'FOUND'
        return [pscustomobject]@{ Engine='ClamAV'; Detected=$hit; Detail=$out.Trim() }
    }
    # Fall back to Windows Defender on-demand, with cloud + sample submission OFF.
    $mp = Join-Path $env:ProgramData 'Microsoft\Windows Defender\Platform'
    $exe = Get-ChildItem $mp -Recurse -Filter MpCmdRun.exe -ErrorAction SilentlyContinue |
           Sort-Object FullName -Descending | Select-Object -First 1
    if (-not $exe) { throw "No ClamAV and no MpCmdRun.exe found. Install ClamAV or enable Defender." }
    try {
        Set-MpPreference -MAPSReporting Disabled -SubmitSamplesConsent NeverSend `
                         -DisableBlockAtFirstSeen $true -ErrorAction Stop
    } catch { Write-Warning "Could not set Defender offline mode (Tamper Protection on?): $_" }
    $out = & $exe.FullName -Scan -ScanType 3 -File $path 2>&1 | Out-String
    $hit = ($LASTEXITCODE -eq 2) -or ($out -match 'Threat|found')
    return [pscustomobject]@{ Engine='Defender'; Detected=$hit; Detail=$out.Trim() }
}

Write-Host "`n=== BLOBCULT scantime-evasion demo (lab only) ===`n" -ForegroundColor Cyan

# 1. Write the harmless EICAR test file. Assembled in parts so this SCRIPT file
#    itself is not flagged by the editor's/host's AV.
$eicar = 'X5O!P%@AP[4\P' + 'ZX54(P^)7CC)7}' + '$EICAR-STANDARD-' + 'ANTIVIRUS-TEST-FILE!$H+H*'
[IO.File]::WriteAllText($normal, $eicar)
Write-Host "[*] Wrote normal test file : $normal ($((Get-Item $normal).Length) bytes)"

# 2. Obfuscate it with BLOBCULT (gen a 32-byte key).
& $blob 'gen-32' $normal $encout '-q' | Out-Null
if (-not (Test-Path $encout)) { throw "blobcult did not produce $encout" }
Write-Host "[*] Wrote BLOBCULT file    : $encout ($((Get-Item $encout).Length) bytes)`n"

# 3. Scan both.
$before = Scan $normal
$after  = Scan $encout

"{0,-22} engine={1,-9} detected={2}" -f 'NORMAL (eicar):',   $before.Engine, $before.Detected | Write-Host
"{0,-22} engine={1,-9} detected={2}" -f 'BLOBCULT (xor):',   $after.Engine,  $after.Detected  | Write-Host

Write-Host "`n--- lesson ---" -ForegroundColor Yellow
if ($before.Detected -and -not $after.Detected) {
    Write-Host "Static signature defeated: the same content is invisible once XORed."
} elseif ($before.Detected -and $after.Detected) {
    Write-Host "Engine flagged both -- it may detect XOR stubs heuristically. Good discussion point."
} else {
    Write-Host "Normal file was NOT flagged -- real-time protection may have eaten EICAR first, or the engine is off."
}
Write-Host "Remember: this is SCANTIME only. It says nothing about behavioral/EDR detection at EXECUTION."
Write-Host "Next: the behavioral half needs no real payload either -- the -t loader's"
Write-Host "VirtualAlloc(RW) -> VirtualProtect(RX) -> CreateThread sequence is visible to telemetry."
Write-Host "See docs/02-loader-and-wx.md and detections/etw/Capture-BlobcultTelemetry.ps1."
Write-Host "And never upload either file to VirusTotal -- see demo notes.`n"
