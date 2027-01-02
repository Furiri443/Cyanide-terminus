# capture_run.ps1 - install a Dopamine IPA, record everything a run says, and
# pull the log the run left in the app's container.
#
# The host's live stream is convenient and unreliable: on the 08:42 run it died
# 28 seconds before the panic, so the interesting lines existed only in a buffer
# that no longer existed. This script therefore records two things at once -
# the live stream, and after it the fsynced file the exploit writes to its own
# container - and the second one survives a reboot.
#
#   .\capture_run.ps1 -Ipa D:\TermiusEX\.work\ipa\7bc3407\Dopamine.ipa -Tag 7bc3407
#
# Stopping the capture is Ctrl+C; the durable file is pulled either way.

param(
    [Parameter(Mandatory = $true)][string]$Ipa,
    [string]$Tag = (Get-Date -Format "yyyyMMdd-HHmmss"),
    [string]$Bundle = "com.opa334.Dopamine",
    [string]$LogDir = "D:\TermiusEX\.work\logs",
    # The CI artifact is ad-hoc signed, and installd only accepts one of those
    # while the device is already jailbroken - which it is not after the run that
    # panics. When the IPA has been signed and installed by hand, pass this.
    [switch]$SkipInstall,
    # Short commit of the IPA that was actually installed. The first line of the
    # durable log names the build it came from, and a hand-signed install that
    # silently carried an older .app is otherwise invisible: two runs an hour
    # apart produced byte-identical exploit sections that way.
    [string]$Expect = ""
)

$ErrorActionPreference = "Stop"
$env:PYTHONUTF8 = "1"
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null

$stream = Join-Path $LogDir "run-$Tag.log"
$durable = Join-Path $LogDir "sptmb-$Tag.log"

function Invoke-pmd {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$Args)
    & python -m pymobiledevice3 @Args
}

# The exploit writes "build <commit> built <date> <time>" as the first line of
# its section. Returns $null when the file predates that line.
function Get-BuildStamp {
    param([string]$Path)
    if (-not (Test-Path $Path)) { return $null }
    $match = Select-String -Path $Path -Pattern '^\[[^\]]*\] build ' -Encoding utf8 |
        Select-Object -First 1
    if ($null -eq $match) { return $null }
    return ($match.Line -replace '^\[[^\]]*\] build ', '').Trim()
}

Write-Host "== device"
Invoke-pmd usbmux list

if (-not $SkipInstall) {
    Write-Host "== install $Ipa"
    Invoke-pmd apps install $Ipa
}
else {
    Write-Host "== install skipped (the signed build is already on the phone)"
}

Write-Host "== durable log recorded before the new run (if any)"
try {
    Invoke-pmd apps pull $Bundle "Documents/sptmb.log" "$durable.prior" | Out-Null
    Write-Host "   previous run copied to $durable.prior"
    $priorBuild = Get-BuildStamp "$durable.prior"
    if ($priorBuild) {
        Write-Host "   previous run was built from: $priorBuild"
        if ($Expect -and ($priorBuild -notlike "*$Expect*")) {
            Write-Warning "the app on the phone was NOT built from $Expect - it is still an older install"
        }
    }
    else {
        Write-Host "   previous run predates the build stamp (an older SPTMBypass)"
    }
}
catch {
    Write-Host "   nothing to pull yet"
}

Write-Host "== live stream -> $stream"
Write-Host "   Start Dopamine on the phone now. Ctrl+C ends the capture."
$streamJob = Start-Job -ScriptBlock {
    param($Out)
    $env:PYTHONUTF8 = "1"
    # --reconnect is a *global* option: after a panic the device disappears for a
    # minute, and without it the capture ends at the moment worth keeping.
    & python -m pymobiledevice3 --reconnect syslog live `
        -e '\[sptm' -e '\[terminus' -e 'Dopamine' -e 'SPTMBypass' `
        --no-color -o $Out
} -ArgumentList $stream

try {
    # Ctrl+C lands here, not in the job, so the durable copy still gets pulled.
    while ($streamJob.State -eq "Running") {
        Receive-Job $streamJob -Keep | Write-Host
        Start-Sleep -Milliseconds 500
    }
}
finally {
    Write-Host "== pulling the durable log from the app container"
    Stop-Job $streamJob -ErrorAction SilentlyContinue
    Remove-Job $streamJob -Force -ErrorAction SilentlyContinue

    $pulled = $false
    foreach ($remote in @("Documents/sptmb.log", "tmp/sptmb.log", "Library/Caches/sptmb.log")) {
        try {
            Invoke-pmd apps pull $Bundle $remote $durable | Out-Null
            Write-Host "   $remote -> $durable"
            $pulled = $true
            break
        }
        catch { }
    }
    if (-not $pulled) { Write-Host "   no durable log: the exploit never reached its file sink" }
    else {
        $thisBuild = Get-BuildStamp $durable
        if ($thisBuild) {
            Write-Host "== this run was built from: $thisBuild"
            if ($Expect -and ($thisBuild -notlike "*$Expect*")) {
                Write-Warning "this run was NOT the $Expect build - the install is stale, results do not apply"
            }
            elseif ($Expect) {
                Write-Host "   confirmed: $Expect"
            }
        }
        else {
            Write-Warning "no build line in the log: this is an SPTMBypass from before the stamp existed"
        }
    }

    Write-Host "== newest panic"
    Get-ChildItem (Join-Path $LogDir "crashes") -Filter *.ips -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending |
        Select-Object -First 1 Name, LastWriteTime
    Write-Host "   pull it with: python -m pymobiledevice3 crash pull $LogDir\crashes -m panic"
}
