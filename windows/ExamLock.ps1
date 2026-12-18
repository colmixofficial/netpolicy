<#
  ExamLock.ps1  -  harmless browser lock for Windows exam PCs

  Runs only in the session of the user who starts it. Needs no admin rights,
  installs nothing and changes no settings. While it runs, every browser window
  that opens is closed and the "Nice try!" exam page appears full screen, with
  an alarm that gets harder with each attempt.

  It stops by itself after -Minutes, at log off, or when Stop-ExamLock.cmd is run.
  Attempts are written to %LOCALAPPDATA%\ExamLock\attempts.log and, if -LogDir
  is given, to <LogDir>\examlock-<COMPUTERNAME>.log as well.

  Panel mode: with -Server, -Key and -Group the PC connects to the exam lock control
  panel (for example https://examlock.techlab.lu). The panel switches the lock on
  and off from the teacher's browser, attempts show up there live, and there is no
  time limit (it runs until log off or Stop-ExamLock). Without -Server nothing changes.

  Start it with Start-ExamLock.cmd (same folder).
#>
param(
    [int]$Minutes = 120,
    [string]$LogDir = "",
    [string]$Server = "",
    [string]$Key = "",
    [string]$Group = "Default"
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
$Server  = $Server.TrimEnd('/')
$Panel   = [bool]$Server
if ($Panel) { $Until = (Get-Date).AddYears(1) } else { $Until = (Get-Date).AddMinutes($Minutes) }
$CfgFile = Join-Path $Base 'agent.json'
$LockOn  = -not $Panel                    # local mode: always on; panel mode: as the panel says
$Pending = @()   # events not yet delivered to the panel
$Token   = ''
$NextPoll = Get-Date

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

# ---- control panel (only with -Server) ------------------------------------------
if ($Panel) { try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch { } }

function Get-Epoch { [int]((Get-Date).ToUniversalTime() - (Get-Date '1970-01-01')).TotalSeconds }

function Add-Event([string]$Kind, [string]$Text) {
    if (-not $Panel) { return }
    $clean = ($Text -replace '[^\x20-\x7E]', '?')
    if ($clean.Length -gt 300) { $clean = $clean.Substring(0, 300) }
    if ($Pending.Count -lt 500) { $script:Pending += @(@{ t = (Get-Epoch); kind = $Kind; text = $clean }) }
}

function Send-Panel([string]$Path, $Body, [string]$Auth) {
    $json = ConvertTo-Json -InputObject $Body -Depth 5 -Compress
    $headers = @{}
    if ($Auth) { $headers['Authorization'] = "Bearer $Auth" }
    Invoke-RestMethod -Uri ($Server + $Path) -Method Post -Body $json -ContentType 'application/json' -Headers $headers -TimeoutSec 4 -ErrorAction Stop
}

# Boot time differs between cloned PCs that share one token (the panel then gives the clone its own token and name)
$Boot = ''; try { $Boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('s') } catch { }
$OldToken = ''

function Connect-Panel {
    try {
        $r = Send-Panel '/api/agent/enroll' @{ key = $Key; hostname = ($env:COMPUTERNAME -replace '[^A-Za-z0-9.-]', '-'); os = 'windows'; group = $Group; prev = $OldToken } ''
        ConvertTo-Json -InputObject @{ url = $Server; group = $Group; token = $r.token } -Compress | Set-Content -Path $CfgFile -ErrorAction SilentlyContinue
        $script:Token = $r.token
    } catch { $script:Token = '' }
}

if ($Panel) {
    # one enrolment per user; a new token is requested when the panel, group or key changed
    try {
        $cfg = Get-Content -Path $CfgFile -Raw -ErrorAction Stop | ConvertFrom-Json
        if ($cfg.url -eq $Server -and $cfg.group -eq $Group -and $cfg.token) { $Token = $cfg.token } elseif ($cfg.token) { $OldToken = $cfg.token }
    } catch { }
}

# App log (group switch): programs with a window, opened/closed since the last poll. The first snapshot is only the baseline.
$AppLog = $false
$Apps = $null
$SkipApps = 'explorer', 'ApplicationFrameHost', 'TextInputHost', 'ShellExperienceHost', 'SearchHost', 'StartMenuExperienceHost', 'LockApp'
function Get-Apps { @(Get-Process | Where-Object { $_.MainWindowHandle -ne 0 -and $SkipApps -notcontains $_.ProcessName } | ForEach-Object { $_.ProcessName } | Sort-Object -Unique) }
function Update-AppLog {
    if (-not $AppLog) { $script:Apps = $null; return }
    $now = Get-Apps
    if ($null -ne $Apps) {
        foreach ($n in $now) { if ($Apps -notcontains $n) { Add-Event 'app' "opened $n ($env:USERNAME)" } }
        foreach ($n in $Apps) { if ($now -notcontains $n) { Add-Event 'app' "closed $n ($env:USERNAME)" } }
    }
    $script:Apps = $now
}

# Web log (group switch): domain names only (DNS cache), never pages or searches. Same fixed notice as on Linux (msg.exe: Pro/Education only).
$WebLog = $false
$WebOn = $false
$WebSeen = @{}
function Update-WebLog {
    if (-not $WebLog) { $script:WebOn = $false; return }
    $now = [DateTime]::UtcNow
    if (-not $WebOn) {
        $script:WebOn = $true
        try { Start-Process -FilePath 'msg.exe' -ArgumentList @('*', '/TIME:20', 'Logging is on: this PC logs the web sites (domain names only) visited during exams. Entries are deleted after 14 days.') -WindowStyle Hidden -ErrorAction SilentlyContinue } catch { }
    }
    $panel = ([Uri]$Server).Host
    $n = 0
    foreach ($e in @(Get-DnsClientCache -ErrorAction SilentlyContinue)) {
        $d = ([string]$e.Entry).TrimEnd('.').ToLower()
        if ($d -notmatch '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$' -or $d -eq $panel -or $d -match '\.(local|arpa|internal|lan)$') { continue }
        if ($WebSeen.ContainsKey($d) -and ($now - $WebSeen[$d]).TotalSeconds -lt 600) { continue }
        $WebSeen[$d] = $now
        if ($n -lt 40) { Add-Event 'web' "visited $d"; $n++ }
    }
    foreach ($k in @($WebSeen.Keys)) { if (($now - $WebSeen[$k]).TotalSeconds -gt 3600) { $WebSeen.Remove($k) } }
}

# Ask the panel what to do. Panel unreachable: keep the current state (fail-safe).
function Sync-Panel {
    if (-not $Token) { Connect-Panel }
    if (-not $Token) { return }
    $batch = @($Pending)
    $sent = $batch.Count
    try {
        $state = 'off'; if ($LockOn) { $state = 'on' }
        $r = Send-Panel '/api/agent/poll' @{ state = $state; users = $env:USERNAME; version = 'win-2.2'; events = $batch; boot = $Boot } $Token
        $script:Pending = @($Pending | Select-Object -Skip $sent)
        $was = $LockOn
        $script:LockOn = [bool]$r.lock
        if ($r.token) {   # the panel found a cloned PC: it gets its own token (and name) now
            $script:Token = $r.token
            ConvertTo-Json -InputObject @{ url = $Server; group = $Group; token = $r.token } -Compress | Set-Content -Path $CfgFile -ErrorAction SilentlyContinue
            return
        }
        $script:AppLog = [bool]$r.applog
        Update-AppLog
        $script:WebLog = [bool]$r.weblog
        Update-WebLog
        if ($r.notify -and $was -ne $LockOn) {   # fixed text; msg.exe exists on Pro/Education, on Home nothing is shown
            $note = 'Exam mode is OFF: internet is open again.'; if ($LockOn) { $note = 'Exam mode is ON: browsers are closed.' }
            try { Start-Process -FilePath 'msg.exe' -ArgumentList @('*', '/TIME:15', $note) -WindowStyle Hidden -ErrorAction SilentlyContinue } catch { }
        }
    } catch {
        $code = 0; if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode }
        if ($code -eq 401) { $script:Token = '' }   # removed in the panel: enrol again
    }
}

Write-Log ("exam lock started, " + $(if ($Panel) { "panel mode ($Server, group $Group)" } else { "runs until {0:HH:mm}" -f $Until }))
Add-Event 'state' "exam lock started on $env:COMPUTERNAME"
$count = 0
$wasOn = $LockOn
$lastAlarm = (Get-Date).AddDays(-1)
$reason = 'time is over'

try {
    while ((Get-Date) -lt $Until) {
        if (Test-Path $StopFlag) { $reason = 'Stop-ExamLock was run'; break }

        if ($Panel -and (Get-Date) -ge $NextPoll) {
            Sync-Panel
            $NextPoll = (Get-Date).AddSeconds(5)
            if ($LockOn -and -not $wasOn) { $count = 0; Write-Log 'lock turned on by the panel'; Add-Event 'state' 'lock turned on' }
            if (-not $LockOn -and $wasOn) { Close-Lock; Write-Log 'lock turned off by the panel'; Add-Event 'state' 'lock turned off' }
            $wasOn = $LockOn
        }
        if (-not $LockOn) { Start-Sleep -Milliseconds 700; continue }   # panel says off: browsers stay untouched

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
                Add-Event 'attempt' "$app opened"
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
    if ($Panel -and $Token) {
        Add-Event 'state' "exam lock stopped ($reason)"
        $LockOn = $false
        Sync-Panel
    }
}
