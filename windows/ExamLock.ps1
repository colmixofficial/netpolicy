<#
  ExamLock.ps1  -  harmless browser lock for Windows exam PCs

  Runs only in the session of the user who starts it. Needs no admin rights,
  installs nothing and changes no settings. While it runs, every browser window
  that opens is closed and the "Nice try!" exam page appears full screen, with
  an alarm that gets harder with each attempt.

  It stops by itself after -Minutes, at log off, or when Stop-ExamLock.cmd is run.
  Attempts are written to %LOCALAPPDATA%\ExamLock\attempts.log and, if -LogDir
  is given, to <LogDir>\examlock-<COMPUTERNAME>.log as well.

  Start it with Start-ExamLock.cmd (same folder).
#>
param(
    [int]$Minutes = 120,
    [string]$LogDir = ""
)

# Browsers that get closed (process name = name shown on the page)
$Browsers = @{
    'msedge'    = 'Microsoft Edge'
    'chrome'    = 'Google Chrome'
    'firefox'   = 'Firefox'
    'opera'     = 'Opera'
    'opera_gx'  = 'Opera GX'
    'brave'     = 'Brave'
    'vivaldi'   = 'Vivaldi'
    'iexplore'  = 'Internet Explorer'
    'chromium'  = 'Chromium'
    'waterfox'  = 'Waterfox'
    'librewolf' = 'LibreWolf'
    'arc'       = 'Arc'
}

$Base     = Join-Path $env:LOCALAPPDATA 'ExamLock'
$EdgeData = Join-Path $Base 'edge'          # separate Edge profile for the lock page
$StopFlag = Join-Path $Base 'stop'
$Page     = Join-Path $Base 'index.html'
$Marker   = 'ExamLock\edge'                 # how our own Edge window is recognised

# Only one copy per user
$others = Get-CimInstance Win32_Process -Filter "Name='powershell.exe' OR Name='pwsh.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.ProcessId -ne $PID -and $_.CommandLine -like '*ExamLock.ps1*' }
if ($others) { exit }

New-Item -ItemType Directory -Force -Path $Base | Out-Null
Remove-Item $StopFlag -Force -ErrorAction SilentlyContinue
Copy-Item (Join-Path $PSScriptRoot 'page\index.html') $Page -Force
$PageUrl = 'file:///' + (($Page -replace '\\', '/') -replace ' ', '%20')
$Until   = (Get-Date).AddMinutes($Minutes)

function Write-Log([string]$Text) {
    $line = '{0:yyyy-MM-dd HH:mm:ss}  {1}  {2}  {3}' -f (Get-Date), $env:COMPUTERNAME, $env:USERNAME, $Text
    Add-Content -Path (Join-Path $Base 'attempts.log') -Value $line -ErrorAction SilentlyContinue
    if ($LogDir) {
        Add-Content -Path (Join-Path $LogDir "examlock-$env:COMPUTERNAME.log") -Value $line -ErrorAction SilentlyContinue
    }
}

# pid -> $true (our lock page) or $false (a browser the student opened)
$Ours = @{}
function Test-Ours($Proc) {
    if ($Ours.ContainsKey($Proc.Id)) { return $Ours[$Proc.Id] }
    $isOurs = $false
    if ($Proc.ProcessName -eq 'msedge') {
        $info = Get-CimInstance Win32_Process -Filter "ProcessId=$($Proc.Id)" -ErrorAction SilentlyContinue
        if ($info) {
            if ($info.CommandLine -and $info.CommandLine.Contains($Marker)) { $isOurs = $true }
            elseif ($Ours[[int]$info.ParentProcessId]) { $isOurs = $true }
        }
    }
    $Ours[$Proc.Id] = $isOurs
    return $isOurs
}

function Get-Browsers {
    Get-Process -Name @($Browsers.Keys) -ErrorAction SilentlyContinue | Sort-Object StartTime
}

function Get-Age($Proc) {
    if ($Proc.StartTime) { return ((Get-Date) - $Proc.StartTime).TotalSeconds }
    return 999
}

function Close-Lock {
    Get-Browsers | Where-Object { Test-Ours $_ } | Stop-Process -Force -ErrorAction SilentlyContinue
}

function Show-Lock([int]$Count, [string]$App) {
    Close-Lock
    Start-Sleep -Milliseconds 300
    $url = '{0}?n={1}&alt=1&tried={2}' -f $PageUrl, $Count, ($App -replace ' ', '%20')
    $edgeArgs = @(
        '--kiosk', $url,
        '--edge-kiosk-type=fullscreen',
        "--user-data-dir=`"$EdgeData`"",
        '--no-first-run',
        '--autoplay-policy=no-user-gesture-required'
    )
    Start-Process -FilePath 'msedge.exe' -ArgumentList $edgeArgs -ErrorAction SilentlyContinue | Out-Null
}

Write-Log ("exam lock started, runs until {0:HH:mm}" -f $Until)
$count = 0
$lastAlarm = (Get-Date).AddDays(-1)
$reason = 'time is over'

try {
    while ((Get-Date) -lt $Until) {
        if (Test-Path $StopFlag) { $reason = 'Stop-ExamLock was run'; break }

        $procs = @(Get-Browsers)
        $alive = @{}
        foreach ($p in $procs) { $alive[$p.Id] = $true }
        foreach ($id in @($Ours.Keys)) { if (-not $alive.ContainsKey($id)) { $Ours.Remove($id) } }

        $foreign = @($procs | Where-Object { -not (Test-Ours $_) })
        $visible = @($foreign | Where-Object { $_.MainWindowHandle -ne 0 })

        # Our lock window showing something other than the exam page (new window, typed address ...)
        $escaped = @($procs | Where-Object {
            (Test-Ours $_) -and $_.MainWindowHandle -ne 0 -and $_.MainWindowTitle -and
            $_.MainWindowTitle -notmatch 'Exam mode|index\.html' -and (Get-Age $_) -gt 6
        })

        if ($visible.Count -gt 0 -or $escaped.Count -gt 0) {
            if ($visible.Count -gt 0) { $app = $Browsers[$visible[0].ProcessName] } else { $app = 'a new browser window' }
            $foreign | Stop-Process -Force -ErrorAction SilentlyContinue
            if ($escaped.Count -gt 0) { Close-Lock }
            if (((Get-Date) - $lastAlarm).TotalSeconds -gt 3) {
                $count++
                $lastAlarm = Get-Date
                Write-Log "attempt #${count}: $app"
                Show-Lock $count $app
            }
        }
        else {
            # Browser processes without a window (background helpers): close quietly
            $foreign | Where-Object { (Get-Age $_) -gt 5 } | Stop-Process -Force -ErrorAction SilentlyContinue
        }

        Start-Sleep -Milliseconds 700
    }
}
finally {
    Close-Lock
    Remove-Item $StopFlag -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 500
    Remove-Item $EdgeData -Recurse -Force -ErrorAction SilentlyContinue
    Write-Log "exam lock stopped ($reason), $count attempt(s)"
}
