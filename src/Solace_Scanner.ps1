<#
    Solace Scanner
    Solace  |  by NotEvilKitty  |  https://solaceclient.com
    --------------------------------------
    READ-ONLY threat check for Windows 10 / 11. It looks for token stealers, trojans,
    RATs, crypto miners and the tricks they use to hide and restart, and writes ONE
    report on the Desktop: "Solace Scanner Report.txt" (detailed log at the bottom).

    What it checks:
      - Windows security status (antivirus, real-time protection, firewall, UAC)
      - Microsoft Defender scan (quick or full) and its past detections
      - Everything that starts with Windows: Run keys, Startup folders, scheduled tasks,
        services, Winlogon, Image File Execution Options, AppInit, WMI subscriptions
      - Running programs (fake Windows names, unsigned programs in user folders, miners)
      - Discord files changed by token stealers (injection)
      - Minecraft mods / clients (.jar) for token-stealer and loader code
      - Hidden programs and scripts in common hiding places (AppData, Temp, ProgramData...)
      - Hosts file, proxy settings, Defender exclusions, browser shortcuts, admin accounts

    What it never does:
      - delete, move or change any file or setting (Defender itself may quarantine
        threats it finds during its scan - that is Defender's normal behaviour)
      - read passwords, tokens, cookies, browser data, Discord messages or personal files
      - upload or send anything anywhere (no internet needed)

    Run "Solace Scanner.exe", or:
      powershell -NoProfile -ExecutionPolicy Bypass -File .\Solace_Scanner.ps1
#>

param(
    [ValidateSet('Quick', 'Full')]
    [string]$Mode = '',
    [switch]$NoElevate
)

$ScriptVersion = '1.1.4'
$ReportName    = 'Solace Scanner Report.txt'

$ErrorActionPreference = 'Continue'
$ProgressPreference    = 'SilentlyContinue'
$Script:StartTime = Get-Date
$Error.Clear()
$Script:IsAdmin = $false
try {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $Script:IsAdmin = (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
} catch { }

$Script:Items    = New-Object System.Collections.ArrayList   # every flagged item
$Script:Skipped  = New-Object System.Collections.ArrayList
$Script:Recs     = New-Object System.Collections.ArrayList
$Script:SigCache = @{}
$order = @{ 'CRITICAL' = 0; 'HIGH' = 1; 'MEDIUM' = 2; 'LOW' = 3 }
$Script:ItemByFile = @{}
$Script:Targets = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
$Scan = [ordered]@{}   # collected data for the report

# =====================================================================
#  LOG + CONSOLE (one file on the Desktop)
# =====================================================================
$Script:Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$Script:LogPath = $null
$Script:LogLines = New-Object System.Collections.ArrayList
try {
    $ld = [Environment]::GetFolderPath('Desktop')
    if (-not $ld -or -not (Test-Path -LiteralPath $ld)) { $ld = $env:USERPROFILE }
    if (-not $ld -or -not (Test-Path -LiteralPath $ld)) { $ld = $env:TEMP }
    $Script:LogPath = Join-Path $ld $ReportName
} catch { $Script:LogPath = $null }
$Script:LogLive = $false

function Hide-User([string]$Text) {
    if (-not $Text) { return $Text }
    $t = $Text
    if ($env:USERPROFILE) { $t = $t.Replace($env:USERPROFILE, '%USERPROFILE%') }
    if ($env:USERNAME) { $t = $t -replace [regex]::Escape("\$env:USERNAME\"), '\<user>\' }
    return $t
}

# Removes anything that looks like a secret from a command line before it is shown.
function Hide-Secrets([string]$Text) {
    if (-not $Text) { return $Text }
    $t = $Text -replace '(?i)(--?(accessToken|uuid|xuid|clientId|session|token|password|pass|pwd|key|secret|auth)[=\s]+)("[^"]*"|\S+)', '$1***'
    $t = $t -replace '(?i)((token|password|pwd|secret|key|auth)=)[^&\s"]+', '$1***'
    if ($t.Length -gt 300) { $t = $t.Substring(0, 300) + ' ...' }
    return (Hide-User $t)
}

function Start-LiveLog {
    if (-not $Script:LogPath -or $Script:LogLive) { return }
    try {
        $t = "SOLACE SCANNER - STILL RUNNING OR DID NOT FINISH`r`nIf the tool closed early, send this file to Solace staff. Log so far:`r`n`r`n"
        $t += (($Script:LogLines | ForEach-Object { $_ }) -join "`r`n") + "`r`n"
        [IO.File]::WriteAllText($Script:LogPath, $t, $Script:Utf8NoBom)
        $Script:LogLive = $true
    } catch { $Script:LogPath = $null }
}

function Write-Log([string]$Level, [string]$Msg) {
    try {
        $line = '{0} [{1,-7}] {2}' -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss.fff'), $Level, (Hide-User $Msg)
        [void]$Script:LogLines.Add($line)
        if ($Script:LogPath -and $Script:LogLive) { [IO.File]::AppendAllText($Script:LogPath, $line + "`r`n", $Script:Utf8NoBom) }
    } catch { }
}

function Get-ErrMsg($Err) {
    try { $e = $Err.Exception; while ($e.InnerException) { $e = $e.InnerException }; return ($e.Message -replace '\s*[\r\n]+\s*', ' ') }
    catch { return "$Err" }
}

function Write-ErrorLog([string]$Where, $Err) {
    try {
        $ii = $Err.InvocationInfo
        $pos = $(if ($ii) { "line $($ii.ScriptLineNumber): $(($ii.Line + '').Trim())" } else { '' })
        Write-Log 'ERROR' "$Where - $(Get-ErrMsg $Err) $pos"
    } catch { }
}

function Write-Ok([string]$t)   { Write-Host "   [OK]   $t" -ForegroundColor Green; Write-Log 'OK' $t }
function Write-Warn([string]$t) { Write-Host "   [!]    $t" -ForegroundColor Yellow; Write-Log 'WARN' $t }
function Write-Bad([string]$t)  { Write-Host "   [X]    $t" -ForegroundColor Red; Write-Log 'PROBLEM' $t }
function Write-Info([string]$t) { Write-Host "   ...    $t" -ForegroundColor DarkGray; Write-Log 'INFO' $t }
function Write-Skip([string]$t) { Write-Host "   [--]   $t" -ForegroundColor DarkYellow; Write-Log 'SKIP' $t }
function Write-Text([string]$t, [ConsoleColor]$c = 'Gray') { Write-Host $t -ForegroundColor $c; if ($t.Trim()) { Write-Log 'TEXT' $t.Trim() } }

function Write-Section([string]$Title, [string]$What) {
    Write-Host ''
    Write-Host ("== {0} " -f $Title).PadRight(66, '=') -ForegroundColor Cyan
    Write-Log 'SECTION' ("---- {0} ---- (at {1:n0} s)" -f $Title, ((Get-Date) - $Script:StartTime).TotalSeconds)
    if ($What) { Write-Host "   $What" -ForegroundColor DarkGray }
}

function Write-Banner {
    Clear-Host
    Write-Host ''
    Write-Host '  ==============================================================' -ForegroundColor Cyan
    Write-Host '                         SOLACE SCANNER                          ' -ForegroundColor White
    Write-Host ("                 version {0}  |  by NotEvilKitty" -f $ScriptVersion) -ForegroundColor DarkGray
    Write-Host  '                       solaceclient.com' -ForegroundColor DarkGray
    Write-Host '  ==============================================================' -ForegroundColor Cyan
    Write-Host ''
}

function Ask-YesNo([string]$Question, [bool]$Default = $false) {
    $hint = $(if ($Default) { '[Y/n]' } else { '[y/N]' })
    while ($true) {
        $a = Read-Host "   ?      $Question $hint"
        if ([string]::IsNullOrWhiteSpace($a)) { Write-Log 'ASK' "$Question -> (Enter) $(if ($Default) { 'yes' } else { 'no' })"; return $Default }
        if ($a -match '^\s*[yY]') { Write-Log 'ASK' "$Question -> yes"; return $true }
        if ($a -match '^\s*[nN]') { Write-Log 'ASK' "$Question -> no"; return $false }
        Write-Host '          Please type Y or N.' -ForegroundColor DarkYellow
    }
}

function Invoke-Safe([string]$Name, [scriptblock]$Block) {
    try { & $Block }
    catch { Write-ErrorLog $Name $_; Write-Warn "$Name could not finish: $(Get-ErrMsg $_)"; [void]$Script:Skipped.Add("$Name - $(Get-ErrMsg $_)") }
}

function Add-Rec([string]$Text) { if (-not ($Script:Recs -contains $Text)) { [void]$Script:Recs.Add($Text) } }
function NotNull($x) { $x | Where-Object { $null -ne $_ } }
function Format-Bytes([double]$b) { if ($b -ge 1GB) { '{0:N1} GB' -f ($b / 1GB) } elseif ($b -ge 1MB) { '{0:N0} MB' -f ($b / 1MB) } else { '{0:N0} KB' -f ($b / 1KB) } }

# =====================================================================
#  FILE CHECKS
# =====================================================================
$Script:SystemNames = @('svchost.exe', 'csrss.exe', 'lsass.exe', 'winlogon.exe', 'explorer.exe', 'dllhost.exe', 'conhost.exe',
    'taskhostw.exe', 'runtimebroker.exe', 'smss.exe', 'services.exe', 'spoolsv.exe', 'wininit.exe', 'lsm.exe', 'ctfmon.exe',
    'dwm.exe', 'sihost.exe', 'fontdrvhost.exe', 'searchindexer.exe', 'searchhost.exe', 'msmpeng.exe', 'securityhealthsystray.exe',
    'securityhealthservice.exe', 'wuauclt.exe', 'taskmgr.exe', 'rundll32.exe', 'regsvr32.exe', 'mshta.exe', 'wscript.exe',
    'cscript.exe', 'powershell.exe', 'cmd.exe', 'audiodg.exe', 'winword.exe')
$Script:FakeWords = 'windows|microsoft|security|defender|update|system32|svchost|taskbar|winlogon|lsass|csrss'
$Script:ScriptExt = '\.(vbs|vbe|js|jse|wsf|wsh|hta)$'
$Script:RunExt    = '\.(exe|scr|com|pif|bat|cmd|ps1|vbs|vbe|js|jse|wsf|wsh|hta|jar|dll|cpl|msi|lnk)$'

function Get-SafeName([string]$p) { if (-not $p) { return '' }; return (($p.Trim('"', ' ') -split '[\\/]')[-1]) }
function Expand-Env([string]$p) { if (-not $p) { return $p }; return [Environment]::ExpandEnvironmentVariables($p) }

function Get-PathClass([string]$p) {
    if (-not $p) { return 'Unknown' }
    $l = $p.ToLower()
    $win = "$env:windir".ToLower()
    if ($win -and $l.StartsWith($win + '\')) { if ($l -like '*\temp\*') { return 'Temp' }; return 'Windows' }
    foreach ($pf in @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramW6432)) { if ($pf -and $l.StartsWith($pf.ToLower() + '\')) { return 'ProgramFiles' } }
    if ($env:TEMP -and $l.StartsWith($env:TEMP.ToLower())) { return 'Temp' }
    if ($l -match '\\appdata\\local\\temp\\|\\temp\\|\\tmp\\') { return 'Temp' }
    if ($env:APPDATA -and $l.StartsWith($env:APPDATA.ToLower() + '\')) { return 'AppData' }
    if ($env:LOCALAPPDATA -and $l.StartsWith($env:LOCALAPPDATA.ToLower() + '\')) { return 'AppData' }
    if ($env:ProgramData -and $l.StartsWith($env:ProgramData.ToLower() + '\')) { return 'ProgramData' }
    if ($env:PUBLIC -and $l.StartsWith($env:PUBLIC.ToLower() + '\')) { return 'Public' }
    if ($l -match '\\(downloads|desktop|documents)\\') { return 'UserFiles' }
    if ($env:USERPROFILE -and $l.StartsWith($env:USERPROFILE.ToLower() + '\')) { return 'UserProfile' }
    return 'Other'
}

function Get-Sig([string]$Path) {
    if (-not $Path) { return $null }
    $k = $Path.ToLower()
    if ($Script:SigCache.ContainsKey($k)) { return $Script:SigCache[$k] }
    $r = [ordered]@{ status = 'Unknown'; signer = ''; microsoft = $false }
    try {
        $s = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
        $r.status = "$($s.Status)"
        if ($s.SignerCertificate) {
            $cn = "$($s.SignerCertificate.Subject)"
            if ($cn -match 'CN="?([^",]+)') { $cn = $Matches[1] }
            $r.signer = $cn
            $r.microsoft = ($cn -match '^Microsoft ')
        }
    } catch { $r.status = 'Error' }
    $Script:SigCache[$k] = $r
    return $r
}

function Get-Sha256([string]$Path) {
    try { return (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash } catch { return '' }
}

# Splits a command line into the program, a second file it runs (script/dll/jar), and the rest.
function Resolve-Command([string]$Cmd) {
    $res = [ordered]@{ exe = $null; file2 = $null; raw = $Cmd }
    if (-not $Cmd) { return $res }
    $c = (Expand-Env $Cmd).Trim()
    $exe = $null; $rest = ''
    if ($c.StartsWith('"')) {
        $end = $c.IndexOf('"', 1)
        if ($end -gt 1) { $exe = $c.Substring(1, $end - 1); $rest = $c.Substring($end + 1).Trim() } else { $exe = $c.Trim('"') }
    } else {
        $m = [regex]::Match($c, '^(.+?\.(exe|com|bat|cmd|scr|pif|vbs|vbe|js|jse|wsf|hta|ps1|jar|lnk|dll|cpl))(\s|$)', 'IgnoreCase')
        if ($m.Success) { $exe = $m.Groups[1].Value; $rest = $c.Substring($m.Length).Trim() }
        else { $parts = $c -split '\s+', 2; $exe = $parts[0]; if ($parts.Count -gt 1) { $rest = $parts[1] } }
    }
    if ($exe -and -not ($exe -match '\\')) {
        foreach ($d in @("$env:windir\System32", "$env:windir", "$env:windir\SysWOW64")) {
            if (-not $d) { continue }
            $try = [IO.Path]::Combine($d, $exe)
            if ([IO.File]::Exists($try)) { $exe = $try; break }
            if (-not ($exe -match '\.') -and [IO.File]::Exists("$try.exe")) { $exe = "$try.exe"; break }
        }
    }
    $res.exe = $exe
    # second file: scripts for wscript/cscript/mshta, -File for powershell, -jar for java, dll for rundll32/regsvr32
    $m2 = [regex]::Match($rest, '("([^"]+\.(vbs|vbe|js|jse|wsf|hta|ps1|jar|dll|bat|cmd|exe))"|(\S+\.(vbs|vbe|js|jse|wsf|hta|ps1|jar|dll|bat|cmd|exe)))', 'IgnoreCase')
    if ($m2.Success) {
        $f2 = $(if ($m2.Groups[2].Value) { $m2.Groups[2].Value } else { $m2.Groups[4].Value })
        $f2 = ($f2 -split ',')[0]
        if ($f2 -and ($f2 -match '\\')) { $res.file2 = $f2 }
    }
    return $res
}

# Scores one thing that runs (autostart entry, task, service, process or loose file).
# Returns: level (HIGH/MEDIUM/LOW/OK), score, reasons, file info.
function Measure-Threat([string]$Name, [string]$Cmd, [string]$FilePath, [string]$Kind) {
    $score = 0
    $why = New-Object System.Collections.ArrayList
    $r = [ordered]@{ level = 'OK'; score = 0; reasons = $why; file = $null; signer = ''; sig = ''; sha = ''; exists = $true; created = $null; pathClass = '' }
    $rc = $(if ($Cmd) { Resolve-Command $Cmd } else { [ordered]@{ exe = $FilePath; file2 = $null; raw = '' } })
    $target = $rc.exe
    $lc = "$Cmd".ToLower()
    $hostName = $(if ($target) { (Get-SafeName $target).ToLower() } else { '' })
    $isScriptHost = $hostName -in @('wscript.exe', 'cscript.exe', 'mshta.exe')
    $isPs = $hostName -in @('powershell.exe', 'pwsh.exe')
    $isLoader = $hostName -in @('rundll32.exe', 'regsvr32.exe', 'java.exe', 'javaw.exe', 'cmd.exe')
    $main = $target
    if (($isScriptHost -or $isPs -or $isLoader) -and $rc.file2) { $main = $rc.file2 }
    $r.file = $main

    # --- what the command line does
    if ($isScriptHost) { $score += 3; [void]$why.Add('runs a script with Windows Script Host (wscript/cscript/mshta) - rarely used by normal apps') }
    if ($isPs -and $lc -match '-enc|-encodedcommand|-e\s+[a-z0-9+/=]{20,}|frombase64string|downloadstring|downloadfile|invoke-webrequest|iwr\s|net\.webclient|iex|invoke-expression|-w(indowstyle)?\s+hidden|bypass') { $score += 4; [void]$why.Add('hidden or encoded PowerShell command (common malware trick)') }
    elseif ($isPs) { $score += 1; [void]$why.Add('starts PowerShell') }
    if ($hostName -eq 'cmd.exe' -and $lc -match 'powershell|mshta|wscript|curl|bitsadmin|certutil|start\s+/min|/b\s') { $score += 2; [void]$why.Add('cmd.exe starts another hidden program') }
    if ($hostName -eq 'regsvr32.exe' -and $lc -match '/i:|scrobj|http') { $score += 4; [void]$why.Add('regsvr32 used to run remote/script code') }
    if ($hostName -eq 'rundll32.exe' -and $rc.file2 -and (Get-PathClass $rc.file2) -in @('AppData', 'Temp', 'ProgramData', 'Public', 'UserFiles', 'UserProfile')) { $score += 3; [void]$why.Add('rundll32 loads a DLL from a user folder') }
    if ($hostName -in @('java.exe', 'javaw.exe') -and $lc -match '-jar' -and $Kind -ne 'Process') { $score += 3; [void]$why.Add('starts a Java program (.jar) automatically - used by Minecraft stealers like fractureiser') }
    if ($lc -match 'stratum\+tcp|stratum\+ssl|xmrig|--donate-level|cryptonight|randomx|nicehash|--cpu-max-threads|-o\s+pool\.|nanopool|minexmr|2miners|ethermine|\.pool\.') { $score += 6; [void]$why.Add('crypto MINER settings in the command line') }
    if ($lc -match 'curl\s|bitsadmin|certutil\s+-urlcache|https?://') { if ($Kind -ne 'Process') { $score += 1; [void]$why.Add('downloads or opens a web address when it starts') } }

    # --- the file itself
    if ($main) {
        $exists = $false
        try { $exists = [IO.File]::Exists($main) -or [IO.Directory]::Exists($main) } catch { $exists = $false }
        $r.exists = $exists
        $pc = Get-PathClass $main
        $r.pathClass = $pc
        $fn = (Get-SafeName $main).ToLower()
        if (-not $exists) {
            [void]$why.Add('file does not exist any more (left-over entry)')
        } else {
            $fi = $null
            try { $fi = Get-Item -LiteralPath $main -Force -ErrorAction Stop } catch { }
            if ($fi) { $r.created = $fi.CreationTime }
            $isExeLike = $fn -match '\.(exe|dll|scr|com|pif|cpl|sys|msi)$'
            $sig = $null
            if ($isExeLike -and $main -match '(?i)^[a-z]:\\Program Files\\WindowsApps\\') {
                $sig = [ordered]@{ status = 'Valid'; signer = 'Microsoft Store package'; microsoft = $false }
                $r.sig = 'Valid'; $r.signer = 'Microsoft Store package'; $score -= 2
            } elseif ($isExeLike) {
                $sig = Get-Sig $main
                $r.sig = $sig.status; $r.signer = $sig.signer
                if ($sig.status -eq 'Valid') { if ($sig.microsoft) { $score -= 3 } else { $score -= 2 } }
                elseif ($sig.status -eq 'HashMismatch') { $score += 4; [void]$why.Add('digital signature is BROKEN (file was changed after signing)') }
                elseif ($sig.status -in @('NotSigned', 'UnknownError', 'NotTrusted', 'Error', 'Unknown')) { $score += 2; [void]$why.Add('not digitally signed') }
            }
            switch ($pc) {
                'Temp'        { if ($Kind -eq 'File') { $score += 1 } else { $score += 3 }; [void]$why.Add('in a TEMP folder') }
                'AppData'     { $score += 1 }
                'ProgramData' { $score += 1 }
                'Public'      { $score += 2; [void]$why.Add('runs from the Public user folder') }
                'UserFiles'   { if ($Kind -ne 'File') { $score += 2; [void]$why.Add('runs from Downloads/Desktop/Documents') } }
            }
            $msSigned = ($sig -and $sig.status -eq 'Valid' -and $sig.microsoft)
            if ($main -match '(?i)^[a-z]:\\Recovery\\' -and -not $msSigned) { $score += 4; [void]$why.Add('hides in the hidden C:\Recovery folder (so it can survive "Reset this PC")') }
            if ($main -match '(?i)\\AppData\\(Local|Roaming)\\Microsoft\\Windows\\(?!Start Menu\\)' -and $isExeLike -and -not ($sig -and $sig.status -eq 'Valid')) { $score += 3; [void]$why.Add("unsigned program inside Windows' own AppData folder (Microsoft never puts unsigned programs there)") }
            if ($main -match '(?i)\\AppData\\(Local|Roaming)\\Microsoft\\[^\\]+\\.*(\\Lib\\site-packages\\|\\python(w)?\.exe$)' ) { $score += 4; [void]$why.Add('a hidden Python program inside a fake Microsoft folder (Python stealers/RATs do this)') }
            if ($Script:SystemNames -contains $fn -and $pc -ne 'Windows' -and -not $msSigned) { $score += 5; [void]$why.Add("uses a Windows system file name ($fn) outside the Windows folder - classic disguise") }
            elseif ($pc -in @('AppData', 'Temp', 'ProgramData', 'Public', 'UserProfile') -and ($fn -match $Script:FakeWords -or "$Name" -match "(?i)$($Script:FakeWords)") -and -not ($sig -and $sig.status -eq 'Valid')) {
                $score += 2; [void]$why.Add('Windows-like name for an unsigned program in a user folder')
            }
            if ($main -match '(?i)\\appdata\\roaming\\(windows|microsoft\\windows\\[^\\]+\.exe$|microsoft\\securityupdates|microsoft\\(windows )?defender)') { $score += 2; [void]$why.Add('hides in a fake "Windows"/"Microsoft" folder inside AppData') }
            if ($fn -match '\.(pdf|doc|docx|jpg|jpeg|png|txt|mp4|mp3|zip|rar)\.(exe|scr|com|pif|vbs|js|bat|cmd)$') { $score += 4; [void]$why.Add('double file extension (e.g. .pdf.exe) - disguised program') }
            if ($fn -match '\.(scr|pif|com)$') { $score += 3; [void]$why.Add('uncommon program type (.scr/.pif/.com)') }
            if ($fn -match $Script:ScriptExt -and $pc -ne 'Windows' -and $pc -ne 'ProgramFiles') { $score += 2; [void]$why.Add('script file (.vbs/.js/.hta) in a user folder') }
            if ($fi -and ($fi.Attributes -band [IO.FileAttributes]::Hidden) -and $pc -notin @('Windows', 'ProgramFiles')) { $score += 2; [void]$why.Add('file is HIDDEN') }
            if ($fi -and ($fi.Attributes -band [IO.FileAttributes]::System) -and $pc -notin @('Windows', 'ProgramFiles')) { $score += 2; [void]$why.Add('file has the SYSTEM attribute in a user folder') }
            if ($main -match '(?i)\\Start Menu\\Programs\\Startup\\' -and $fn -match '\.(vbs|vbe|js|jse|wsf|hta|bat|cmd|ps1|exe|scr|com|pif)$' -and -not ($sig -and $sig.status -eq 'Valid')) { $score += $(if ($fn -match $Script:ScriptExt) { 3 } else { 2 }); [void]$why.Add('script/program placed directly in the Startup folder') }
            if ($fi -and $fi.CreationTime -gt (Get-Date).AddDays(-14) -and -not ($sig -and $sig.status -eq 'Valid')) { $score += 1; [void]$why.Add("created recently ($($fi.CreationTime.ToString('yyyy-MM-dd')))") }
        }
    }
    if ($main -match '(?i)\\Temp\\is-[a-z0-9]+\.tmp\\[^\\]+\.tmp$') { $score -= 3 }   # Inno Setup installer helper
    if ($main -and $r.exists) { try { [void]$Script:Targets.Add($main) } catch { } }
    if ($Kind -eq 'File') { $score -= 1 }   # loose files: need more than "unsigned in AppData" to be shown
    $r.score = $score
    $r.level = $(if ($score -ge 6) { 'HIGH' } elseif ($score -ge 3) { 'MEDIUM' } elseif ($score -ge 1) { 'LOW' } else { 'OK' })
    return $r
}

# Records a flagged item for the report and prints it.
function Add-Item([string]$Level, [string]$Area, [string]$Name, [string]$Detail, $Reasons, [string]$File, [string]$Signer, [string]$Sha) {
    $it = [ordered]@{ level = $Level; area = $Area; name = $Name; detail = (Hide-User $Detail); reasons = (New-Object System.Collections.ArrayList); file = (Hide-User $File); signer = $Signer; sha = $Sha }
    foreach ($w in @($Reasons)) { if ($w) { [void]$it.reasons.Add($w) } }
    [void]$Script:Items.Add($it)
    if ($File -and -not $Script:ItemByFile.ContainsKey($File.ToLower())) { $Script:ItemByFile[$File.ToLower()] = $it }
    $txt = "[$Level] $Name"
    switch ($Level) { 'CRITICAL' { Write-Bad $txt } 'HIGH' { Write-Bad $txt } 'MEDIUM' { Write-Warn $txt } default { Write-Info $txt } }
    foreach ($w in @($Reasons)) { if ($w) { Write-Host "          - $w" -ForegroundColor DarkGray; Write-Log 'WHY' "    $w" } }
}

function Add-Measured([string]$Area, [string]$Name, [string]$Detail, $m) {
    if ($m.level -eq 'OK' -or $m.level -eq 'LOW') { return }
    $sha = ''
    if ($m.file -and $m.exists -and (Test-Path -LiteralPath $m.file -PathType Leaf)) { $sha = Get-Sha256 $m.file }
    Add-Item $m.level $Area $Name $Detail $m.reasons $m.file $(if ($m.signer) { "$($m.signer) ($($m.sig))" } elseif ($m.sig) { $m.sig } else { '' }) $sha
}

# =====================================================================
#  START
# =====================================================================
Write-Log 'START' '==================================================================='
Write-Log 'START' 'Solace - by NotEvilKitty - solaceclient.com'
Write-Log 'START' ("Solace Scanner {0} started. Mode argument: '{1}'" -f $ScriptVersion, $Mode)
try {
    Write-Log 'START' ("PowerShell {0}, {1}-bit, Windows {2}, culture {3}, admin {4}, started from {5}" -f $PSVersionTable.PSVersion, $(if ([Environment]::Is64BitProcess) { 64 } else { 32 }), [Environment]::OSVersion.Version, (Get-Culture).Name, $Script:IsAdmin, $(if ($env:SOLACE_LAUNCHER) { 'exe' } else { 'script' }))
} catch { }

Write-Banner
Write-Text '  This tool looks for token stealers, trojans, miners and other threats.'
Write-Text '  It is READ-ONLY: it does not delete or change anything on your PC.'
Write-Text '  It does not read your passwords, tokens, cookies or personal files.'
Write-Text '  Nothing is uploaded. One report is saved on your Desktop.'
try {
    $osb = [int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop).CurrentBuildNumber
    Write-Log 'START' ("Windows build {0} = {1}" -f $osb, $(if ($osb -ge 22000) { 'Windows 11' } elseif ($osb -ge 10240) { 'Windows 10' } else { 'older than Windows 10' }))
    if ($osb -lt 10240) { Write-Warn 'This tool is made for Windows 10 and 11. Some checks may not work here.' }
} catch { }
Write-Text ''

if ($Script:IsAdmin) { Write-Ok 'Running as administrator (full scan possible).' }
else {
    Write-Warn 'Not running as administrator.'
    Write-Info 'Without it, these are limited: Defender scan and exclusions, services, all-users startup, some tasks.'
    if (-not $NoElevate -and $PSCommandPath) {
        if (Ask-YesNo 'Restart this tool as administrator? (recommended)' $true) {
            try {
                if ($env:SOLACE_LAUNCHER -and (Test-Path -LiteralPath $env:SOLACE_LAUNCHER)) {
                    if ($Mode) { Start-Process -FilePath $env:SOLACE_LAUNCHER -ArgumentList "-Mode $Mode" -Verb RunAs -ErrorAction Stop }
                    else { Start-Process -FilePath $env:SOLACE_LAUNCHER -Verb RunAs -ErrorAction Stop }
                } else {
                    $argList = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`""
                    if ($Mode) { $argList += " -Mode $Mode" }
                    Start-Process -FilePath 'powershell.exe' -ArgumentList $argList -Verb RunAs -ErrorAction Stop
                }
                exit
            } catch { Write-ErrorLog 'Restart as administrator' $_; Write-Warn 'Could not restart as administrator. Continuing with limited checks.' }
        }
    }
}

if (-not $Mode) {
    Write-Text ''
    Write-Text '  Choose a scan:' White
    Write-Text '    1) Quick scan  - about 5-15 minutes (recommended first)'
    Write-Text '    2) Full scan   - Defender scans EVERY file on the PC + deeper checks (30 min - 2+ hours)'
    Write-Text '    3) Exit'
    while (-not $Mode) {
        $c = Read-Host '   ?      Type 1-3 and press Enter'
        Write-Log 'ASK' "Menu choice: '$c'"
        switch ($c.Trim()) { '1' { $Mode = 'Quick' } '2' { $Mode = 'Full' } '3' { exit } default { Write-Host '          Please type 1, 2 or 3.' -ForegroundColor DarkYellow } }
    }
}
$Full = ($Mode -eq 'Full')
Write-Log 'INFO' "Mode chosen: $Mode"
Start-LiveLog
Write-Text ''
Write-Text "  Scan: $Mode. Please keep this window open. You can keep using the PC." White

# =====================================================================
#  1. SECURITY STATUS
# =====================================================================
Write-Section 'Security status' 'Antivirus, real-time protection, firewall and UAC.'
$Scan.av = @()
$Scan.defender = $null
$Script:DefenderActive = $false
Invoke-Safe 'Antivirus list' {
    foreach ($p in @(Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop)) {
        $st = [int]$p.productState
        $on = (($st -shr 12) -band 0xF) -eq 1
        $upToDate = (($st -shr 4) -band 0xF) -eq 0
        $Scan.av += [ordered]@{ name = "$($p.displayName)"; enabled = $on; upToDate = $upToDate }
        if ($on) { Write-Ok "Antivirus: $($p.displayName) (on$(if (-not $upToDate) { ', OUT OF DATE' }))" } else { Write-Warn "Antivirus: $($p.displayName) is OFF" }
    }
    if (@($Scan.av).Count -eq 0) { Write-Warn 'No antivirus is registered with Windows.' }
    if (@($Scan.av | Where-Object { $_.enabled }).Count -eq 0) {
        Add-Item 'HIGH' 'Security' 'No antivirus is turned on' 'Windows reports no active antivirus.' @('Malware often turns off antivirus. Turn on Microsoft Defender in Windows Security.') '' '' ''
    }
    if (@($Scan.av | Where-Object { $_.name -match '360|Qihoo|Tencent|Baidu' }).Count) {
        Add-Rec 'You use 360 Total Security (or a similar suite). It is very heavy and blocks Windows Defender. Many users switch back to the built-in Microsoft Defender, which is free and strong.'
    }
}
Invoke-Safe 'Microsoft Defender status' {
    $ms = Get-MpComputerStatus -ErrorAction Stop
    $Scan.defender = [ordered]@{
        running = "$($ms.AMRunningMode)"; av = [bool]$ms.AntivirusEnabled; rtp = [bool]$ms.RealTimeProtectionEnabled
        sigDate = $(if ($ms.AntivirusSignatureLastUpdated) { $ms.AntivirusSignatureLastUpdated.ToString('yyyy-MM-dd') } else { '' })
        sigAgeDays = [int]$ms.AntivirusSignatureAge; tamper = [bool]$ms.IsTamperProtected
        lastQuick = $(if ($ms.QuickScanEndTime) { $ms.QuickScanEndTime.ToString('yyyy-MM-dd HH:mm') } else { 'never' })
        lastFull = $(if ($ms.FullScanEndTime) { $ms.FullScanEndTime.ToString('yyyy-MM-dd HH:mm') } else { 'never' })
    }
    $d = $Scan.defender
    $Script:DefenderActive = $d.av -and ($d.running -match 'Normal|^$')
    Write-Ok ("Microsoft Defender: mode {0}, antivirus {1}, real-time {2}, signatures {3}, tamper protection {4}" -f $d.running, $(if ($d.av) { 'on' } else { 'off' }), $(if ($d.rtp) { 'on' } else { 'OFF' }), $d.sigDate, $(if ($d.tamper) { 'on' } else { 'off' }))
    if ($Script:DefenderActive -and -not $d.rtp) { Add-Item 'HIGH' 'Security' 'Defender real-time protection is OFF' '' @('Real-time protection stops threats before they run. Malware often turns it off.') '' '' '' }
    if ($Script:DefenderActive -and $d.sigAgeDays -gt 7) { Add-Item 'MEDIUM' 'Security' "Defender virus definitions are $($d.sigAgeDays) days old" '' @('Run Windows Update so Defender knows the newest threats.') '' '' '' }
}
Invoke-Safe 'Firewall and UAC' {
    foreach ($fp in @(Get-NetFirewallProfile -ErrorAction Stop)) {
        if (-not $fp.Enabled) { Add-Item 'MEDIUM' 'Security' "Windows Firewall is OFF for the $($fp.Name) network profile" '' @('Turn it back on in Windows Security > Firewall & network protection.') '' '' '' }
    }
    $lua = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction Stop).EnableLUA
    if ($lua -eq 0) { Add-Item 'MEDIUM' 'Security' 'User Account Control (UAC) is turned OFF' '' @('Without UAC, any program can change the whole system without asking.') '' '' '' }
    else { Write-Ok 'Firewall and UAC checked.' }
}
Invoke-Safe 'Defender policies' {
    foreach ($k in @('HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection')) {
        if (-not (Test-Path $k)) { continue }
        $pp = Get-ItemProperty $k
        foreach ($n in @('DisableAntiSpyware', 'DisableAntiVirus', 'DisableRealtimeMonitoring', 'DisableBehaviorMonitoring', 'DisableIOAVProtection', 'DisableOnAccessProtection')) {
            if ($pp.$n -eq 1) { Add-Item 'HIGH' 'Tampering' "Defender is turned off by a policy ($n = 1)" $k @('Malware often sets this policy to switch Defender off. Normal home PCs do not have it.') '' '' '' }
        }
    }
}
Invoke-Safe 'Defender exclusions' {
    if (-not $Script:IsAdmin) { Write-Skip 'Defender exclusions (needs administrator)'; return }
    if (-not $Script:DefenderActive) { Write-Skip 'Defender exclusions (Defender is not running)'; return }
    $pref = Get-MpPreference -ErrorAction Stop
    $ex = @()
    foreach ($p in @(NotNull $pref.ExclusionPath)) { $ex += "path: $p" }
    foreach ($p in @(NotNull $pref.ExclusionProcess)) { $ex += "process: $p" }
    foreach ($p in @(NotNull $pref.ExclusionExtension)) { $ex += "extension: $p" }
    $Scan.exclusions = $ex
    foreach ($e in $ex) {
        $dev = $e -match '(?i)jetbrains|android|\.gradle|\\\.m2|visual studio|\\code\\|node_modules|\\repos\\|\\source\\'
        $wide = $e -match '(?i)^path: ([a-z]:\\?|[a-z]:\\users\\[^\\]+\\?|[a-z]:\\users\\?)$'
        $risky = (-not $dev) -and ($wide -or $e -match '(?i)appdata|\\temp|programdata|extension: \.?(exe|dll|bat|ps1|vbs|js|jar|scr)$|\\public')
        if ($wide) { Add-Item 'HIGH' 'Tampering' "Defender skips a WHOLE folder: $e" '' @('Defender will not scan anything inside it - Downloads, AppData, Desktop... Malware adds exclusions like this, and even if you added it yourself it leaves you unprotected. Remove it unless you really need it: Windows Security > Virus & threat protection > Manage settings > Exclusions.') '' '' '' }
        elseif ($risky) { Add-Item 'HIGH' 'Tampering' "Risky Defender exclusion: $e" '' @('Malware adds exclusions so Defender skips its folder. Remove it in Windows Security > Virus & threat protection > Exclusions unless you added it yourself.') '' '' '' }
        else { Write-Info "Defender exclusion: $e" }
    }
    if ($ex.Count -eq 0) { Write-Ok 'No Defender exclusions.' }
}

# =====================================================================
#  2. MICROSOFT DEFENDER SCAN
# =====================================================================
Write-Section 'Microsoft Defender scan' $(if ($Full) { 'Full scan of every file. This can take a long time - leave the window open.' } else { 'Quick scan of the places malware usually hides.' })
$Scan.defScan = 'not run'
$Scan.detections = @()
Invoke-Safe 'Defender scan' {
    if (-not $Script:DefenderActive) {
        $other = @($Scan.av | Where-Object { $_.enabled -and $_.name -notmatch 'Defender' } | ForEach-Object { $_.name }) -join ', '
        Write-Skip "Defender is not your active antivirus$(if ($other) { " ($other is)" }). Run a full scan in that antivirus too."
        $Scan.defScan = "skipped - Defender not active$(if ($other) { "; active antivirus: $other" })"
        if ($other) { Add-Rec "Open $other and run its FULL scan as well." }
        return
    }
    if (-not $Script:IsAdmin) { Write-Skip 'Defender scan needs administrator.'; $Scan.defScan = 'skipped - needs administrator'; return }
    $type = $(if ($Full) { 'FullScan' } else { 'QuickScan' })
    $t0 = Get-Date
    Write-Info "Updating Defender definitions first (if online)..."
    try { Update-MpSignature -ErrorAction Stop | Out-Null; Write-Ok 'Definitions updated.' } catch { Write-Skip "Definition update: $(Get-ErrMsg $_)" }
    Write-Info "Running Defender $type ..."
    $job = Start-MpScan -ScanType $type -AsJob -ErrorAction Stop
    $last = Get-Date
    while ($job.State -eq 'Running' -or $job.State -eq 'NotStarted') {
        Start-Sleep -Seconds 5
        if (((Get-Date) - $last).TotalSeconds -ge 60) { $last = Get-Date; Write-Info ("still scanning... {0:n0} min so far" -f ((Get-Date) - $t0).TotalMinutes) }
    }
    $jerr = $null
    try { Receive-Job $job -ErrorAction Stop | Out-Null } catch { $jerr = Get-ErrMsg $_ }
    $mins = [math]::Round(((Get-Date) - $t0).TotalMinutes, 1)
    if ($jerr) {
        Write-Warn "Defender scan (PowerShell) ended with: $jerr - trying MpCmdRun..."
        $mp = @(Get-ChildItem "$env:ProgramData\Microsoft\Windows Defender\Platform\*\MpCmdRun.exe" -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1 | ForEach-Object { $_.FullName })
        if (-not $mp) { $mp = @("$env:ProgramFiles\Windows Defender\MpCmdRun.exe") }
        if (Test-Path -LiteralPath $mp[0]) {
            $st = $(if ($Full) { 2 } else { 1 })
            & $mp[0] -Scan -ScanType $st 2>&1 | ForEach-Object { if ("$_".Trim()) { Write-Log 'MPCMD' "$_" } }
            $mins = [math]::Round(((Get-Date) - $t0).TotalMinutes, 1)
            if ($LASTEXITCODE -eq 0) { Write-Ok "Defender $type finished with MpCmdRun ($mins min)."; $Scan.defScan = "$type finished with MpCmdRun in $mins min" }
            elseif ($LASTEXITCODE -eq 2) { Write-Bad "Defender found threats ($mins min)."; $Scan.defScan = "$type with MpCmdRun: THREATS FOUND" }
            else { Write-Warn "MpCmdRun exit code $LASTEXITCODE"; $Scan.defScan = "$type could not run (PowerShell: $jerr; MpCmdRun exit $LASTEXITCODE) - run a scan in Windows Security" }
        } else { $Scan.defScan = "$type ended with error after $mins min: $jerr" }
    }
    else { Write-Ok "Defender $type finished ($mins min)."; $Scan.defScan = "$type finished in $mins min" }
}
Invoke-Safe 'Defender detections' {
    $threats = @{}
    foreach ($t in @(Get-MpThreat -ErrorAction SilentlyContinue)) { $threats["$($t.ThreatID)"] = $t }
    $since = (Get-Date).AddDays(-60)
    foreach ($d in @(Get-MpThreatDetection -ErrorAction Stop | Where-Object { $_.InitialDetectionTime -ge $since } | Sort-Object InitialDetectionTime -Descending | Select-Object -First 40)) {
        $t = $threats["$($d.ThreatID)"]
        $name = $(if ($t) { "$($t.ThreatName)" } else { "Threat ID $($d.ThreatID)" })
        $sev = $(if ($t) { switch ([int]$t.SeverityID) { 5 { 'Severe' } 4 { 'High' } 2 { 'Moderate' } 1 { 'Low' } default { "$($t.SeverityID)" } } } else { '?' })
        $act = switch ([int]$d.ThreatStatusID) { 1 { 'detected' } 2 { 'cleaned' } 3 { 'quarantined' } 4 { 'removed' } 5 { 'allowed' } 6 { 'blocked' } 102 { 'quarantine failed' } 103 { 'remove failed' } 104 { 'allow failed' } 106 { 'block failed' } 107 { 'cleaned' } default { "status $($d.ThreatStatusID)" } }
        $res = @($d.Resources | ForEach-Object { Hide-User ("$_" -replace '^\w+:_', '') }) | Select-Object -First 3
        $Scan.detections += [ordered]@{ time = $d.InitialDetectionTime.ToString('yyyy-MM-dd HH:mm'); name = $name; severity = $sev; action = $act; files = $res }
        $stillActive = $act -match 'detected|failed|allowed'
        $lvl = $(if ($stillActive) { 'CRITICAL' } elseif ($d.InitialDetectionTime -gt $Script:StartTime.AddMinutes(-1)) { 'HIGH' } else { 'MEDIUM' })
        $why = @("Defender: $name, severity $sev, $act on $($d.InitialDetectionTime.ToString('yyyy-MM-dd HH:mm'))")
        if ($name -match '(?i)stealer|spy|passw|token|rat|backdoor|remcos|njrat|asyncrat|redline|lumma|vidar|raccoon|discord') { $why += 'This kind of threat steals accounts or gives remote control. Change your passwords from another device.' }
        Add-Item $lvl 'Defender' "Defender detection: $name" ($res -join '; ') $why '' '' ''
    }
    if (@($Scan.detections).Count -eq 0) { Write-Ok 'No Defender detections in the last 60 days.' }
}

# =====================================================================
#  3. STARTUP / AUTOSTART
# =====================================================================
Write-Section 'Programs that start with Windows' 'Run keys, Startup folders, Winlogon, IFEO, AppInit, WMI.'
$Scan.autostart = New-Object System.Collections.ArrayList
$Script:AutoTargets = @{}
function Add-Autostart([string]$Source, [string]$Name, [string]$Cmd) {
    $m = $null
    try { $m = Measure-Threat $Name $Cmd $null 'Autostart' } catch { Write-Log 'ERROR' "autostart $Name : $(Get-ErrMsg $_)"; return }
    [void]$Scan.autostart.Add([ordered]@{ source = $Source; name = $Name; cmd = (Hide-Secrets $Cmd); level = $m.level; m = $m })
    if ($m.file) { $k = $m.file.ToLower(); if (-not $Script:AutoTargets.ContainsKey($k)) { $Script:AutoTargets[$k] = 0 }; $Script:AutoTargets[$k]++ }
}
Invoke-Safe 'Run keys' {
    $keys = @(
        @('HKCU Run', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'),
        @('HKCU RunOnce', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce'),
        @('HKLM Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'),
        @('HKLM RunOnce', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'),
        @('HKLM Run (32-bit)', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'),
        @('HKLM RunOnce (32-bit)', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce'),
        @('HKCU Policies Run', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'),
        @('HKLM Policies Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'),
        @('HKCU Load', 'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\Windows')
    )
    foreach ($k in $keys) {
        if (-not (Test-Path -LiteralPath $k[1])) { continue }
        $key = Get-Item -LiteralPath $k[1]
        foreach ($n in $key.GetValueNames()) {
            if ($k[0] -eq 'HKCU Load' -and $n -notin @('Load', 'Run')) { continue }
            if ([string]::IsNullOrEmpty($n)) { continue }
            $v = "$($key.GetValue($n, $null, 'DoNotExpandEnvironmentNames'))"
            if ($v) { Add-Autostart $k[0] $n $v }
        }
    }
}
Invoke-Safe 'Startup folders' {
    $shell = $null; try { $shell = New-Object -ComObject WScript.Shell } catch { }
    foreach ($f in @(@('Startup folder (you)', [Environment]::GetFolderPath('Startup')), @('Startup folder (all users)', [Environment]::GetFolderPath('CommonStartup')))) {
        if (-not $f[1] -or -not (Test-Path -LiteralPath $f[1])) { continue }
        foreach ($file in @(Get-ChildItem -LiteralPath $f[1] -Force -File -ErrorAction SilentlyContinue)) {
            if ($file.Name -ieq 'desktop.ini') { continue }
            $cmd = "`"$($file.FullName)`""
            if ($shell -and $file.Extension -ieq '.lnk') { try { $sc = $shell.CreateShortcut($file.FullName); if ($sc.TargetPath) { $cmd = "`"$($sc.TargetPath)`" $($sc.Arguments)" } } catch { } }
            Add-Autostart $f[0] $file.Name $cmd
        }
    }
}
Invoke-Safe 'Winlogon' {
    $wl = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction Stop
    if ($wl.Shell -and $wl.Shell.Trim() -notmatch '^(explorer\.exe|C:\\Windows\\explorer\.exe)$') { Add-Item 'HIGH' 'Tampering' "Winlogon Shell changed: $($wl.Shell)" '' @('Windows should start explorer.exe here. Malware adds itself to start with every login.') '' '' '' }
    if ($wl.Userinit -and ($wl.Userinit.TrimEnd(',', ' ') -split ',' | Where-Object { $_ -and $_.Trim() -notmatch '(?i)\\system32\\userinit\.exe$' }).Count -gt 0) { Add-Item 'HIGH' 'Tampering' "Winlogon Userinit has extra programs: $($wl.Userinit)" '' @('Only userinit.exe should be here.') '' '' '' }
    $wu = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue
    if ($wu -and $wu.Shell) { Add-Item 'HIGH' 'Tampering' "Per-user Winlogon Shell set: $($wu.Shell)" '' @('Normal PCs do not have this. It replaces or adds to the Windows desktop at login.') '' '' '' }
}
Invoke-Safe 'Image File Execution Options' {
    $base = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
    foreach ($sk in @(Get-ChildItem -LiteralPath $base -ErrorAction Stop)) {
        $p = Get-ItemProperty -LiteralPath $sk.PSPath -ErrorAction SilentlyContinue
        if ($p.Debugger -and "$($p.Debugger)" -notmatch '(?i)vsjitdebugger|ntsd -d|systemsettingsadminflows') {
            Add-Item 'HIGH' 'Tampering' "Program hijack: $($sk.PSChildName) runs '$($p.Debugger)' instead" '' @('Malware uses this to block tools (like Task Manager) or to start itself.') '' '' ''
        }
    }
    $sp = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit'
    if (Test-Path $sp) { foreach ($sk in @(Get-ChildItem -LiteralPath $sp)) { $p = Get-ItemProperty -LiteralPath $sk.PSPath; if ($p.MonitorProcess) { Add-Item 'HIGH' 'Tampering' "SilentProcessExit runs '$($p.MonitorProcess)' when $($sk.PSChildName) closes" '' @('Rare persistence trick used by malware.') '' '' '' } } }
}
Invoke-Safe 'AppInit DLLs' {
    foreach ($k in @('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows')) {
        $p = Get-ItemProperty $k -ErrorAction SilentlyContinue
        if ($p -and "$($p.AppInit_DLLs)".Trim() -and $p.LoadAppInit_DLLs -eq 1) { Add-Item 'HIGH' 'Tampering' "AppInit_DLLs loads into every program: $($p.AppInit_DLLs)" $k @('Old trick to inject a DLL into all programs.') '' '' '' }
    }
}
Invoke-Safe 'WMI subscriptions' {
    foreach ($c in @(Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer -ErrorAction Stop)) {
        $cls = $c.CimClass.CimClassName
        if ($cls -eq 'CommandLineEventConsumer') {
            $cmd = "$($c.CommandLineTemplate) $($c.ExecutablePath)"
            Add-Item $(if ($cmd -match '(?i)powershell|wscript|mshta|appdata|temp|http') { 'HIGH' } else { 'MEDIUM' }) 'Tampering' "WMI auto-run '$($c.Name)': $(Hide-Secrets $cmd)" '' @('Hidden WMI event that runs a command. Fileless malware uses this; normal home PCs almost never have one.') '' '' ''
        } elseif ($cls -eq 'ActiveScriptEventConsumer') {
            Add-Item 'HIGH' 'Tampering' "WMI script consumer '$($c.Name)'" '' @('Hidden WMI script. Very rare on normal PCs - a strong sign of fileless malware.') '' '' ''
        }
    }
}
# multiple autostart places for the same file
foreach ($a in $Scan.autostart) {
    if ($a.m.file) { $cnt = $Script:AutoTargets[$a.m.file.ToLower()]; if ($cnt -ge 2) { $a.m.score += 2; [void]$a.m.reasons.Add("starts from $cnt different places (to make sure it always runs)"); $a.m.level = $(if ($a.m.score -ge 6) { 'HIGH' } elseif ($a.m.score -ge 3) { 'MEDIUM' } elseif ($a.m.score -ge 1) { 'LOW' } else { 'OK' }); $a.level = $a.m.level } }
}
foreach ($a in $Scan.autostart) { Add-Measured 'Startup' "$($a.name) ($($a.source))" $a.cmd $a.m }
Write-Ok ("Startup entries checked: {0}" -f $Scan.autostart.Count)

# =====================================================================
#  4. SCHEDULED TASKS
# =====================================================================
Write-Section 'Scheduled tasks' 'Hidden tasks are a favourite way for malware to restart itself.'
$Scan.tasksChecked = 0
Invoke-Safe 'Scheduled tasks' {
    foreach ($t in @(Get-ScheduledTask -ErrorAction Stop)) {
        foreach ($act in @($t.Actions)) {
            if (-not $act.Execute) { continue }
            $Scan.tasksChecked++
            $cmd = "`"$($act.Execute)`" $($act.Arguments)"
            $isMsPath = "$($t.TaskPath)" -like '\Microsoft\*'
            $m = $null
            try { $m = Measure-Threat $t.TaskName $cmd $null 'Task' } catch { Write-Log 'ERROR' "task $($t.TaskName): $(Get-ErrMsg $_)"; continue }
            if ($isMsPath -and $m.pathClass -in @('Windows', 'ProgramFiles') -and $m.score -lt 6) { continue }
            if ($t.Settings.Hidden -and $m.score -ge 2) { $m.score += 1; [void]$m.reasons.Add('task is marked HIDDEN') }
            if ($isMsPath -and $m.pathClass -notin @('Windows', 'ProgramFiles', '')) { $m.score += 3; [void]$m.reasons.Add('pretends to be a Microsoft task but runs a file from a user folder') }
            $m.level = $(if ($m.score -ge 6) { 'HIGH' } elseif ($m.score -ge 3) { 'MEDIUM' } elseif ($m.score -ge 1) { 'LOW' } else { 'OK' })
            Add-Measured 'Task' "Task: $($t.TaskPath)$($t.TaskName)" (Hide-Secrets $cmd) $m
        }
    }
    Write-Ok "Scheduled task actions checked: $($Scan.tasksChecked)"
}

# =====================================================================
#  5. SERVICES
# =====================================================================
Write-Section 'Services' 'Background services that are not part of Windows.'
$Scan.servicesChecked = 0
Invoke-Safe 'Services' {
    foreach ($s in @(Get-CimInstance Win32_Service -ErrorAction Stop)) {
        if (-not $s.PathName) { continue }
        $Scan.servicesChecked++
        $m = $null
        try { $m = Measure-Threat $s.Name $s.PathName $null 'Service' } catch { Write-Log 'ERROR' "service $($s.Name): $(Get-ErrMsg $_)"; continue }
        if ($m.pathClass -eq 'Windows' -and $m.score -lt 3) { continue }
        if ($m.pathClass -in @('AppData', 'Temp', 'Public', 'UserFiles', 'UserProfile')) { $m.score += 3; [void]$m.reasons.Add('a Windows service that runs from a user folder') }
        $m.level = $(if ($m.score -ge 6) { 'HIGH' } elseif ($m.score -ge 3) { 'MEDIUM' } elseif ($m.score -ge 1) { 'LOW' } else { 'OK' })
        Add-Measured 'Service' "Service: $($s.Name) ($($s.DisplayName), $($s.StartMode), $($s.State))" (Hide-Secrets $s.PathName) $m
    }
    Write-Ok "Services checked: $($Scan.servicesChecked)"
}

# =====================================================================
#  6. RUNNING PROGRAMS
# =====================================================================
Write-Section 'Running programs' 'Fake Windows names, unsigned programs in user folders, crypto miners.'
$Scan.procChecked = 0
Invoke-Safe 'Running programs' {
    $cpu1 = @{}; foreach ($p in @(Get-Process -ErrorAction SilentlyContinue)) { try { $cpu1[$p.Id] = $p.TotalProcessorTime.TotalMilliseconds } catch { } }
    Start-Sleep -Seconds 3
    $cpuPct = @{}; $cores = [Environment]::ProcessorCount
    foreach ($p in @(Get-Process -ErrorAction SilentlyContinue)) { try { if ($cpu1.ContainsKey($p.Id)) { $cpuPct[$p.Id] = [math]::Round((($p.TotalProcessorTime.TotalMilliseconds - $cpu1[$p.Id]) / 3000) * 100 / $cores, 1) } } catch { } }
    $seen = @{}
    $mine = @{}; $mine[[int]$PID] = 1
    try { $me = Get-CimInstance Win32_Process -Filter "ProcessId=$PID" -ErrorAction Stop; if ($me) { $mine[[int]$me.ParentProcessId] = 1 } } catch { }
    foreach ($p in @(Get-CimInstance Win32_Process -ErrorAction Stop)) {
        if (-not $p.ExecutablePath) { continue }
        if ($mine.ContainsKey([int]$p.ProcessId)) { continue }
        if ($env:SOLACE_LAUNCHER -and $p.ExecutablePath -eq $env:SOLACE_LAUNCHER) { continue }
        if ("$($p.CommandLine)" -match '(?i)Solace-(Scanner|PC-Optimizer|Network-Diagnostics)\\app\\') { continue }
        if ("$($p.CommandLine)" -match '(?i)\\Solace[ _][^\\"]*\.(bat|exe)') { continue }
        try { $vi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($p.ExecutablePath); if ($vi.CompanyName -eq 'Solace' -and "$($vi.LegalCopyright)" -like '*NotEvilKitty*') { continue } } catch { }
        $Scan.procChecked++
        $key = "$($p.ExecutablePath)|$($p.CommandLine)".ToLower()
        if ($seen.ContainsKey($key)) { continue }; $seen[$key] = 1
        $m = $null
        try { $m = Measure-Threat $p.Name "`"$($p.ExecutablePath)`" $($p.CommandLine -replace '^\s*("[^"]+"|\S+)', '')" $null 'Process' } catch { Write-Log 'ERROR' "process $($p.Name): $(Get-ErrMsg $_)"; continue }
        $c = $cpuPct[[int]$p.ProcessId]
        if ($c -ge 25 -and $m.sig -ne 'Valid' -and $m.pathClass -notin @('Windows', 'ProgramFiles')) { $m.score += 3; [void]$m.reasons.Add("uses $c% CPU and is unsigned in a user folder (possible miner)") }
        $m.level = $(if ($m.score -ge 6) { 'HIGH' } elseif ($m.score -ge 3) { 'MEDIUM' } elseif ($m.score -ge 1) { 'LOW' } else { 'OK' })
        if ($m.level -in @('HIGH', 'MEDIUM')) {
            $conns = @()
            try { $conns = @(Get-NetTCPConnection -OwningProcess $p.ProcessId -State Established -ErrorAction Stop | Where-Object { $_.RemoteAddress -notmatch '^(127\.|::1|0\.0\.0\.0)' } | ForEach-Object { "$($_.RemoteAddress):$($_.RemotePort)" } | Select-Object -Unique -First 6) } catch { }
            if ($conns.Count) { [void]$m.reasons.Add("connected to: $($conns -join ', ')") }
        }
        Add-Measured 'Process' "Running: $($p.Name) (PID $($p.ProcessId)$(if ($null -ne $c) { ", CPU $c%" }))" (Hide-Secrets $p.CommandLine) $m
    }
    Write-Ok "Running programs checked: $($Scan.procChecked)"
}

# =====================================================================
#  7. DISCORD
# =====================================================================
Write-Section 'Discord check' 'Token stealers change Discord files so they can grab your login again and again.'
$Scan.discord = @()
Invoke-Safe 'Discord' {
    $found = $false
    foreach ($flavor in @('Discord', 'DiscordPTB', 'DiscordCanary', 'DiscordDevelopment', 'Lightcord')) {
        $root = Join-Path $env:LOCALAPPDATA $flavor
        if (-not (Test-Path -LiteralPath $root)) { continue }
        foreach ($app in @(Get-ChildItem -LiteralPath $root -Directory -Filter 'app-*' -ErrorAction SilentlyContinue)) {
            foreach ($core in @(Get-ChildItem -LiteralPath (Join-Path $app.FullName 'modules') -Directory -Filter 'discord_desktop_core-*' -ErrorAction SilentlyContinue)) {
                $dir = Join-Path $core.FullName 'discord_desktop_core'
                $idx = Join-Path $dir 'index.js'
                if (-not (Test-Path -LiteralPath $idx)) { continue }
                $found = $true
                $txt = [IO.File]::ReadAllText($idx)
                $clean = ($txt -replace '\s', '')
                $label = "$flavor $($app.Name)"
                $extras = @(Get-ChildItem -LiteralPath $dir -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -notin @('index.js', 'core.asar', 'package.json', 'app') } | ForEach-Object { $_.Name })
                if ($clean -eq "module.exports=require('./core.asar');" -or $clean -eq 'module.exports=require("./core.asar");') {
                    $Scan.discord += "$label - clean"
                    Write-Ok "$label - Discord core file is clean"
                } elseif ($txt -match '(?i)betterdiscord|vencord|equicord|replugged|powercord|openasar|moonlight') {
                    $Scan.discord += "$label - modified by a Discord client mod (BetterDiscord/Vencord or similar)"
                    Add-Item 'MEDIUM' 'Discord' "$label - Discord is modified by a client mod" '' @('Client mods (BetterDiscord, Vencord...) change this file on purpose. If you did NOT install one, treat this as a token stealer.', "file size: $($txt.Length) bytes") $idx '' (Get-Sha256 $idx)
                } else {
                    $why = @("Discord's core file should be 1 line but is $($txt.Length) bytes. Extra code here is the classic Discord TOKEN STEALER injection.")
                    if ($txt -match '(?i)webhook') { $why += 'it contains a Discord webhook (used to send stolen data)' }
                    if ($txt -match '(?i)https?://') { $why += 'it contains web addresses' }
                    $Scan.discord += "$label - INJECTED"
                    Add-Item 'CRITICAL' 'Discord' "$label - Discord has been INJECTED (token stealer)" '' $why $idx '' (Get-Sha256 $idx)
                }
                if ($extras.Count) {
                    Add-Item 'HIGH' 'Discord' "$label - unknown files next to the Discord core: $($extras -join ', ')" '' @('Stealers often add folders like "initiation" here.') $dir '' ''
                }
            }
        }
    }
    if (-not $found) { Write-Info 'Discord desktop app not found.' }
}

# =====================================================================
#  8. MINECRAFT MODS AND CLIENTS (.jar)
# =====================================================================
Write-Section 'Minecraft mods and clients' 'Checks .jar files for token-stealer and loader code.'
$Scan.jarsScanned = 0
$Scan.jarErrors = 0
$Scan.jarFlagged = @()
Invoke-Safe 'Minecraft jars' {
    $jars = New-Object System.Collections.Generic.HashSet[string]
    function Add-Jars([string]$Pattern, [int]$Depth = 0) {
        if ([string]::IsNullOrWhiteSpace($Pattern) -or $Pattern -match '^\\') { return }
        foreach ($dir in @(Resolve-Path -Path $Pattern -ErrorAction SilentlyContinue)) {
            $p = "$($dir.ProviderPath)"
            if (-not (Test-Path -LiteralPath $p -PathType Container)) { continue }
            $files = $(if ($Depth -gt 0) { Get-ChildItem -LiteralPath $p -Filter *.jar -File -Recurse -Depth $Depth -Force -ErrorAction SilentlyContinue } else { Get-ChildItem -LiteralPath $p -Filter *.jar -File -Force -ErrorAction SilentlyContinue })
            foreach ($f in @($files)) { [void]$jars.Add($f.FullName) }
        }
    }
    $docs = [Environment]::GetFolderPath('MyDocuments')
    Add-Jars "$env:APPDATA\.minecraft\mods" 1
    Add-Jars "$env:APPDATA\ModrinthApp\profiles\*\mods" 1
    Add-Jars "$env:APPDATA\com.modrinth.theseus\profiles\*\mods" 1
    Add-Jars "$env:APPDATA\PrismLauncher\instances\*\.minecraft\mods" 1
    Add-Jars "$env:APPDATA\PrismLauncher\instances\*\minecraft\mods" 1
    Add-Jars "$env:USERPROFILE\curseforge\minecraft\Instances\*\mods" 1
    Add-Jars "$docs\Curseforge\Minecraft\Instances\*\mods" 1
    Add-Jars "$env:APPDATA\gdlauncher_next\instances\*\mods" 1
    Add-Jars "$env:APPDATA\gdlauncher_carbon\data\instances\*\instance\mods" 1
    Add-Jars "$env:APPDATA\ATLauncher\instances\*\mods" 1
    Add-Jars "$env:USERPROFILE\.lunarclient\profiles\*\mods" 1
    Add-Jars "$env:APPDATA\.feather\user-mods" 1
    Add-Jars "$env:USERPROFILE\Downloads" 0
    Add-Jars "$env:USERPROFILE\Desktop" 0
    Add-Jars "$env:APPDATA" 0
    Add-Jars "$env:LOCALAPPDATA" 0
    Add-Jars "$env:LOCALAPPDATA\Microsoft Edge" 0
    Add-Jars "$env:TEMP" 0
    Add-Jars ([Environment]::GetFolderPath('Startup')) 0
    if ($Full) {
        Add-Jars "$env:APPDATA\.minecraft\versions" 2
        Add-Jars "$env:APPDATA\.minecraft" 0
        Add-Jars "$env:USERPROFILE\Downloads" 3
        Add-Jars "$env:USERPROFILE\Desktop" 3
    }
    if (Test-Path -LiteralPath "$env:APPDATA\.tlauncher") {
        Add-Rec 'TLauncher is installed. Cracked launchers and mods/clients from random sites are the most common way Minecraft players get token stealers. Only download mods from Modrinth or CurseForge.'
    }
    $list = @($jars)
    $Scan.jarsScanned = $list.Count
    Write-Info "Found $($list.Count) .jar file(s) to check."
    if ($list.Count -eq 0) { return }

    $rows = @()
    $tmpIn = Join-Path $env:TEMP ("solace-jars-{0}.txt" -f $PID)
    $tmpOut = Join-Path $env:TEMP ("solace-jars-{0}.tsv" -f $PID)
    [IO.File]::WriteAllLines($tmpIn, [string[]]$list, $Script:Utf8NoBom)
    $usedFast = $false
    if ($env:SOLACE_LAUNCHER -and (Test-Path -LiteralPath $env:SOLACE_LAUNCHER)) {
        Write-Info 'Scanning jars (fast scanner)...'
        & $env:SOLACE_LAUNCHER --solace-jarscan $tmpIn $tmpOut | Out-Null
        if (Test-Path -LiteralPath $tmpOut) { $usedFast = $true; $rows = @(Get-Content -LiteralPath $tmpOut -Encoding UTF8) }
    }
    if (-not $usedFast) {
        Write-Info 'Scanning jars (slower built-in scanner)...'
        Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
        $rules = [ordered]@{
            WEBHOOK = 'discord(app)?\.com/api/webhooks'; TELEGRAM = 'api\.telegram\.org/bot'; TOKEN_PATH = 'local storage[\\/]leveldb'
            BROWSER_CREDS = '[\\/]login data|encrypted_key|cryptunprotectdata'; ACCOUNT_FILES = 'launcher_accounts|microsoft_accounts\.json|settings/game/accounts\.json'
            SESSION_TOKEN = 'func_148254_d|field_148258_c|getaccesstoken'; IP_LOOKUP = 'api\.ipify\.org|ip-api\.com|checkip\.amazonaws|ipinfo\.io|icanhazip'
            EXFIL_HOST = 'pastebin\.com/raw|gofile\.io|transfer\.sh|ngrok\.io'; EXEC = 'java/lang/processbuilder|powershell|cmd\.exe|schtasks'
            STARTUP_PATH = 'programs[\\/]startup|currentversion\\run'; FRACTUREISER = '85\.217\.144\.130|107\.189\.3\.101|libwebgl64'
        }
        $enc = [Text.Encoding]::GetEncoding(28591)
        foreach ($j in $list) {
            $hits = [ordered]@{}; $err = ''; $n = 0
            try {
                $z = [IO.Compression.ZipFile]::OpenRead($j)
                try {
                    foreach ($e in $z.Entries) {
                        $n++
                        if ($e.Length -le 0 -or $e.Length -gt 8MB -or $e.FullName -notmatch '(?i)\.(class|json|txt|properties)$') { continue }
                        $sr = $e.Open(); $ms = New-Object IO.MemoryStream; $sr.CopyTo($ms); $sr.Close()
                        $txt = $enc.GetString($ms.ToArray())
                        foreach ($rk in $rules.Keys) { if (-not $hits.Contains($rk) -and $txt -match "(?i)$($rules[$rk])") { $hits[$rk] = $e.FullName } }
                    }
                } finally { $z.Dispose() }
            } catch { $err = Get-ErrMsg $_ }
            $sha = $(if ($hits.Count) { Get-Sha256 $j } else { '' })
            $rows += ("{0}`t{1}`t{2}`t{3}`t{4}`t{5}" -f $j, (@($hits.Keys) -join ','), ((@($hits.Keys) | ForEach-Object { "$_=$($hits[$_])" }) -join ' | '), $sha, $n, $err)
        }
    }
    Remove-Item -LiteralPath $tmpIn, $tmpOut -Force -ErrorAction SilentlyContinue

    foreach ($row in $rows) {
        $f = $row -split "`t"
        if ($f.Count -lt 6) { continue }
        $path = $f[0]; $ids = @(($f[1] -split ',') | Where-Object { $_ }); $where = $f[2]; $sha = $f[3]; $err = $f[5]
        if ($err) { $Scan.jarErrors++; Write-Log 'JAR' "could not read $(Hide-User $path): $err"; continue }
        if ($ids.Count -eq 0) { continue }
        $has = @{}; foreach ($i in $ids) { $has[$i] = $true }
        $send = $has['WEBHOOK'] -or $has['TELEGRAM'] -or $has['EXFIL_HOST']
        $grab = $has['TOKEN_PATH'] -or $has['BROWSER_CREDS'] -or $has['ACCOUNT_FILES']
        $why = New-Object System.Collections.ArrayList
        if ($has['FRACTUREISER']) { [void]$why.Add('contains known FRACTUREISER malware addresses (Minecraft mod malware from 2023)') }
        if ($has['WEBHOOK']) { [void]$why.Add('has a Discord webhook address (a way to SEND data to someone)') }
        if ($has['TELEGRAM']) { [void]$why.Add('sends messages to a Telegram bot') }
        if ($has['TOKEN_PATH']) { [void]$why.Add('reads Discord/browser "Local Storage" (where Discord tokens are kept)') }
        if ($has['BROWSER_CREDS']) { [void]$why.Add('touches browser saved logins/cookies or their encryption key') }
        if ($has['ACCOUNT_FILES']) { [void]$why.Add('reads Minecraft launcher account files (Microsoft/Lunar/Essential logins)') }
        if ($has['SESSION_TOKEN']) { [void]$why.Add('reads your Minecraft session token') }
        if ($has['IP_LOOKUP']) { [void]$why.Add('looks up your public IP address') }
        if ($has['EXFIL_HOST']) { [void]$why.Add('uses file/paste upload sites') }
        if ($has['EXEC']) { [void]$why.Add('can start other programs (cmd/PowerShell)') }
        if ($has['STARTUP_PATH']) { [void]$why.Add('writes to Windows startup (to run again after restart)') }
        $lvl = 'LOW'
        $strongSend = $has['WEBHOOK'] -or $has['TELEGRAM']
        if ($has['FRACTUREISER'] -or ($strongSend -and ($grab -or $has['SESSION_TOKEN'])) -or ($has['EXFIL_HOST'] -and $grab)) { $lvl = 'CRITICAL' }
        elseif (($grab -and ($has['EXEC'] -or $has['STARTUP_PATH'])) -or (($has['WEBHOOK'] -or $has['TELEGRAM']) -and $has['IP_LOOKUP'])) { $lvl = 'HIGH' }
        elseif ($grab -or $has['WEBHOOK'] -or $has['TELEGRAM'] -or ($has['EXEC'] -and $has['STARTUP_PATH'])) { $lvl = 'MEDIUM' }
        $Scan.jarFlagged += [ordered]@{ path = (Hide-User $path); level = $lvl; ids = ($ids -join ','); where = $where }
        Write-Log 'JAR' "$lvl $(Hide-User $path): $($ids -join ',') [$where]"
        if ($lvl -in @('CRITICAL', 'HIGH', 'MEDIUM')) {
            if ($lvl -eq 'MEDIUM') { [void]$why.Add('Some real mods (chat bridges, account tools) do this too - check where you got it.') }
            [void]$why.Add("found in: $where")
            Add-Item $lvl 'Minecraft' ("Jar: " + (Get-SafeName $path)) '' $why $path '' $sha
        }
    }
    $okCount = $Scan.jarsScanned - @($Scan.jarFlagged | Where-Object { $_.level -ne 'LOW' }).Count
    Write-Ok "Jars checked: $($Scan.jarsScanned) ($okCount without stealer signs$(if ($Scan.jarErrors) { ", $($Scan.jarErrors) could not be read" }))"
}

# =====================================================================
#  9. HIDING PLACES (loose programs and scripts)
# =====================================================================
Write-Section 'Common hiding places' 'Programs and scripts dropped in AppData, Temp, ProgramData, Public...'
$Scan.filesChecked = 0
$Scan.sigLimitHit = $false
Invoke-Safe 'Hiding places' {
    $depth = $(if ($Full) { 4 } else { 2 })
    $roots = @(
        @($env:APPDATA, $depth), @($env:LOCALAPPDATA, $(if ($Full) { 3 } else { 1 })), @($env:TEMP, $depth), @($env:PUBLIC, $depth),
        @($env:ProgramData, $(if ($Full) { 2 } else { 1 })), @([Environment]::GetFolderPath('Startup'), 0), @([Environment]::GetFolderPath('CommonStartup'), 0),
        @("$env:windir\Temp", 1), @("$env:LOCALAPPDATA\Microsoft\Windows", 4), @("$env:APPDATA\Microsoft", 3), @("$env:SystemDrive\Recovery", 3)
    )
    if ($Full) { $roots += , @("$env:USERPROFILE\Downloads", 2); $roots += , @("$env:USERPROFILE\Desktop", 1) }
    $skip = '(?i)\\(node_modules|\.git|packages|windowsapps|steamapps|crashpad|code cache|gpucache|service worker|webcache|inetcache|cache_data|\.minecraft\\(assets|libraries|versions)|ModrinthApp\\meta|\.lunarclient\\(jre|offline|textures)|Microsoft\\Windows\\(Recent|INetCache|Explorer|WebCache))(\\|$)'
    $maxSig = $(if ($Full) { 6000 } else { 2500 }); $sigDone = 0
    $seenF = @{}
    foreach ($r in $roots) {
        $root = $r[0]; $dep = $r[1]
        if (-not $root -or -not (Test-Path -LiteralPath $root)) { continue }
        $stack = New-Object System.Collections.Stack
        $stack.Push(@($root, 0))
        while ($stack.Count -gt 0) {
            $cur = $stack.Pop(); $dir = $cur[0]; $lvlD = $cur[1]
            $entries = $null
            try { $entries = [IO.Directory]::GetFileSystemEntries($dir) } catch { continue }
            foreach ($en in $entries) {
                $attr = $null
                try { $attr = [IO.File]::GetAttributes($en) } catch { continue }
                if ($attr -band [IO.FileAttributes]::Directory) {
                    if ($attr -band [IO.FileAttributes]::ReparsePoint) { continue }
                    if ($lvlD -lt $dep -and $en -notmatch $skip) { $stack.Push(@($en, $lvlD + 1)) }
                    continue
                }
                if ($en -notmatch '(?i)\.(exe|scr|com|pif|vbs|vbe|js|jse|wsf|wsh|hta|bat|cmd|ps1|cpl)$') { continue }
                if ($en -match '(?i)\.(js|jse)$' -and $en -notmatch '(?i)\\Temp\\[^\\]+$|\\Start Menu\\Programs\\Startup\\') { continue }
                if ((Get-SafeName $en) -match '(?i)^(Solace|ProjectSMP)_.*\.ps1$') { continue }
                $k = $en.ToLower(); if ($seenF.ContainsKey($k)) { continue }; $seenF[$k] = 1
                $Scan.filesChecked++
                if ($en -match '(?i)\.(exe|scr|com|pif|cpl)$') { $sigDone++; if ($sigDone -gt $maxSig) { $Scan.sigLimitHit = $true; continue } }
                $m = $null
                try { $m = Measure-Threat ((Get-SafeName $en)) $null $en 'File' } catch { continue }
                if ($Script:AutoTargets.ContainsKey($k)) { continue }   # already reported under startup
                Add-Measured 'File' ("File: " + (Get-SafeName $en)) $en $m
            }
        }
    }
    Write-Ok "Program/script files checked: $($Scan.filesChecked)$(if ($Scan.sigLimitHit) { ' (limit reached - run Full scan for more)' })"
}


# =====================================================================
#  9b. SOLACE DEEP SCAN (own content engine)
# =====================================================================
Write-Section 'Solace deep scan' 'Opens programs and scripts and looks INSIDE them for stealer / RAT / dropper code.'
$Scan.deep = $null
Invoke-Safe 'Solace deep scan' {
    if (-not ($env:SOLACE_LAUNCHER -and (Test-Path -LiteralPath $env:SOLACE_LAUNCHER))) {
        Write-Skip 'The deep scan needs "Solace Scanner.exe" (it was started as a plain script).'
        $Scan.deep = 'skipped - run Solace Scanner.exe for the deep scan'
        return
    }
    $roots = New-Object System.Collections.ArrayList
    $add = { param($p, $d) if ($p -and (Test-Path -LiteralPath $p)) { [void]$roots.Add("$p|$d") } }
    if ($Full) {
        foreach ($v in @([IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq 'Fixed' -and $_.IsReady })) { & $add $v.RootDirectory.FullName 25 }
        & $add "$env:windir\Temp" 6
        Write-Info 'Full deep scan: every program and script on all your drives (the Windows folder itself is skipped). This can take a while.'
    } else {
        & $add $env:APPDATA 5; & $add $env:LOCALAPPDATA 4; & $add $env:TEMP 4; & $add $env:ProgramData 3; & $add $env:PUBLIC 4
        & $add ([Environment]::GetFolderPath('Startup')) 1; & $add ([Environment]::GetFolderPath('CommonStartup')) 1
        & $add "$env:USERPROFILE\Downloads" 3; & $add "$env:USERPROFILE\Desktop" 3; & $add "$env:windir\Temp" 3
        & $add ([Environment]::GetFolderPath('MyDocuments')) 2
        & $add "$env:SystemDrive\Recovery" 4
    }
    foreach ($t in @($Script:Targets)) { if ($t -notmatch '(?i)\\windows\\(system32|syswow64|winsxs)\\') { [void]$roots.Add("$t|-1") } }
    $tmpIn = Join-Path $env:TEMP ("solace-deep-{0}.txt" -f $PID)
    $tmpOut = Join-Path $env:TEMP ("solace-deep-{0}.tsv" -f $PID)
    [IO.File]::WriteAllLines($tmpIn, [string[]]@($roots), $Script:Utf8NoBom)
    $maxMb = $(if ($Full) { 96 } else { 48 })
    Write-Info 'Scanning file contents...'
    $t0 = Get-Date
    $runEngine = {
        param($inFile, $outFile, $mb)
        Remove-Item -LiteralPath $outFile -Force -ErrorAction SilentlyContinue
        & $env:SOLACE_LAUNCHER --solace-filescan $inFile $outFile $mb 2>&1 | ForEach-Object { $l = "$_"; if ($l -like 'progress*') { Write-Info ("deep scan " + $l) } elseif ($l) { Write-Log 'DEEP' $l } }
        return $LASTEXITCODE
    }
    $code = & $runEngine $tmpIn $tmpOut $maxMb
    $okOut = (Test-Path -LiteralPath $tmpOut) -and ((Get-Content -LiteralPath $tmpOut -TotalCount 1) -like '#SUMMARY*')
    if (-not $okOut) {
        $why = $(if (Test-Path -LiteralPath $tmpOut) { (Get-Content -LiteralPath $tmpOut -Raw) } else { "no result file (exit code $code) - an antivirus may have stopped it" })
        Write-Warn "Deep scan engine problem: $why"
        Write-Log 'DEEP' "engine failed: $why"
        if ($Full) {
            Write-Info 'Trying again with the quick folders only...'
            $quick = @("$env:APPDATA|5", "$env:LOCALAPPDATA|4", "$env:TEMP|4", "$env:ProgramData|3", "$env:PUBLIC|4", "$([Environment]::GetFolderPath('Startup'))|1", "$env:USERPROFILE\Downloads|3", "$env:USERPROFILE\Desktop|3", "$env:SystemDrive\Recovery|4") + @($roots | Where-Object { $_ -like '*|-1' })
            [IO.File]::WriteAllLines($tmpIn, [string[]]$quick, $Script:Utf8NoBom)
            $code = & $runEngine $tmpIn $tmpOut 48
        }
    }
    if (-not (Test-Path -LiteralPath $tmpOut)) { throw "the deep scan engine did not produce results (exit code $code). If 360/another antivirus blocked Solace Scanner.exe, allow it and scan again." }
    $lines = @(Get-Content -LiteralPath $tmpOut -Encoding UTF8)
    Remove-Item -LiteralPath $tmpIn, $tmpOut -Force -ErrorAction SilentlyContinue
    $sum = $lines | Where-Object { $_ -like '#SUMMARY*' } | Select-Object -First 1
    if ($sum) { $sp = $sum -split "`t"; $Scan.deep = "{0} files ({1}) scanned in {2}s, {3} with matches, {4} unreadable" -f $sp[1], (Format-Bytes ([double]$sp[2])), $sp[5], $sp[3], $sp[4] }
    $flagged = 0
    foreach ($ln in $lines) {
        if (-not $ln -or $ln -like '#SUMMARY*') { continue }
        $f = $ln -split "`t"
        if ($f.Count -lt 7) { continue }
        $path = $f[0]; $sha = $f[4]; $created = $f[5]; $hidden = ($f[6] -eq 'H')
        $cnt = @{}; foreach ($pair in ($f[1] -split ',')) { $kv = $pair -split ':'; if ($kv.Count -eq 2) { $cnt[$kv[0]] = [int]$kv[1] } }
        $samples = $f[2]
        $fn = (Get-SafeName $path).ToLower()
        $isBin = $fn -match '\.(exe|dll|scr|com|pif|cpl)$'
        $sig = $null; if ($isBin) { $sig = Get-Sig $path }
        if ($sig -and $sig.status -eq 'Valid' -and $sig.microsoft) { continue }
        $score = 0; $why = New-Object System.Collections.ArrayList
        $send = $cnt['WEBHOOK'] -or $cnt['TELEGRAM'] -or ($cnt['EXFIL'] -ge 2)
        $grab = $cnt['TOKEN_PATH'] -or $cnt['CRYPTO_WALLET'] -or $cnt['APP_CREDS'] -or ($cnt['BROWSER_DB'] -ge 3)
        if ($cnt['RAT_FAMILY']) { $score += 5; [void]$why.Add('contains the name of a known RAT / stealer family') }
        if ($cnt['DEFENDER_KILL']) { $score += 4; [void]$why.Add('tries to switch off Defender or add Defender exclusions') }
        if ($cnt['WEBHOOK']) { $score += 3; [void]$why.Add('has a Discord webhook (sends data to someone)') }
        if ($cnt['TELEGRAM']) { $score += 3; [void]$why.Add('sends data to a Telegram bot') }
        if (-not $cnt['WEBHOOK'] -and -not $cnt['TELEGRAM'] -and $cnt['EXFIL']) { $score += 1; [void]$why.Add('uses upload sites or IP-lookup sites') }
        if ($cnt['TOKEN_PATH']) { $score += 2; [void]$why.Add('reads Discord / browser token storage (Local Storage\leveldb)') }
        if ($cnt['CRYPTO_WALLET']) { $score += 2; [void]$why.Add('looks for crypto wallets') }
        if ($cnt['APP_CREDS']) { $score += 2; [void]$why.Add('looks for saved logins of other apps (Minecraft launchers, Steam, Telegram, Roblox...)') }
        if ($cnt['BROWSER_DB']) { $score += 1; [void]$why.Add('mentions browser saved passwords/cookies files') }
        if ($send -and $grab) { $score += 4; [void]$why.Add('STEALS AND SENDS: it both collects logins/tokens and sends data out - classic token stealer') }
        if ($cnt['ANTI_ANALYSIS'] -ge 4) { $score += 2; [void]$why.Add("checks for $($cnt['ANTI_ANALYSIS']) analysis tools / virtual machines (malware hides from researchers)") }
        if ($cnt['PS_OBF'] -ge 2) { $score += 3; [void]$why.Add('downloads or runs hidden/encoded PowerShell code') } elseif ($cnt['PS_OBF']) { $score += 1 }
        if ($cnt['VBS_DROP'] -ge 2) { $score += 2; [void]$why.Add('script that downloads/writes files and runs programs (dropper)') }
        if ($cnt['PERSIST']) { $score += 1; [void]$why.Add('adds itself to Windows startup') }
        if ($cnt['PACKER_PY']) { $score += 1; [void]$why.Add('packed Python/Node program (many Discord stealers are built this way)') }
        if ($cnt['KEYLOG']) { $score += 1; [void]$why.Add('can read key presses') }
        $pc = Get-PathClass $path
        if ((-not $sig -or $sig.status -ne 'Valid') -and $pc -in @('AppData', 'Temp', 'Public', 'ProgramData', 'UserFiles', 'UserProfile')) { $score += 1 }
        if ($hidden -and $pc -notin @('Windows', 'ProgramFiles')) { $score += 1; [void]$why.Add('file is hidden') }
        if ($sig -and $sig.status -eq 'Valid') { $score -= 6 }
        $lvl = $(if ($score -ge 9) { 'CRITICAL' } elseif ($score -ge 6) { 'HIGH' } elseif ($score -ge 3) { 'MEDIUM' } else { '' })
        Write-Log 'DEEP' ("score {0} {1}: {2} [{3}]" -f $score, (Hide-User $path), $f[1], $samples)
        if (-not $lvl) { continue }
        $flagged++
        [void]$why.Add("matched: $samples")
        if ($sig -and $sig.signer) { [void]$why.Add("signed by $($sig.signer) ($($sig.status))") } elseif ($isBin) { [void]$why.Add('not digitally signed') }
        $key = $path.ToLower()
        if ($Script:ItemByFile.ContainsKey($key)) {
            $it = $Script:ItemByFile[$key]
            [void]$it.reasons.Add('--- Solace deep scan (file contents) ---')
            foreach ($w in $why) { [void]$it.reasons.Add($w) }
            if ($order[$lvl] -lt $order[$it.level]) { $it.level = $lvl }
            if (-not $it.sha) { $it.sha = $sha }
            Write-Bad "[$($it.level)] deep scan also found stealer/malware code in: $($it.name)"
        } else {
            Add-Item $lvl 'Content' ("Deep scan: " + (Get-SafeName $path) + " (created $created)") '' $why $path $(if ($sig) { "$($sig.signer) ($($sig.status))" } else { '' }) $sha
        }
    }
    Write-Ok "Deep scan: $($Scan.deep). Flagged: $flagged"
}

# =====================================================================
#  10. SYSTEM TAMPERING
# =====================================================================
Write-Section 'System tampering' 'Hosts file, proxy, browser shortcuts, admin accounts.'
Invoke-Safe 'Hosts file' {
    $hp = "$env:windir\System32\drivers\etc\hosts"
    $lines = @(Get-Content -LiteralPath $hp -ErrorAction Stop | Where-Object { $_ -and $_.Trim() -notmatch '^#' -and $_.Trim() })
    $Scan.hosts = $lines.Count
    foreach ($l in $lines) {
        if ($l -match '(?i)microsoft|windowsupdate|defender|virustotal|malwarebytes|kaspersky|avast|avg|eset|bitdefender|norton|mcafee|discord|google|minecraft|mojang|modrinth|curseforge') {
            Add-Item 'HIGH' 'Tampering' "Hosts file blocks/redirects: $($l.Trim())" $hp @('Malware edits the hosts file to block antivirus sites or redirect logins.') '' '' ''
        } else { Write-Info "Hosts file entry: $($l.Trim())" }
    }
    if ($lines.Count -eq 0) { Write-Ok 'Hosts file is clean.' }
}
Invoke-Safe 'Proxy' {
    $is = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction Stop
    if ($is.ProxyEnable -eq 1 -and $is.ProxyServer) { Add-Item $(if ($is.ProxyServer -match '127\.0\.0\.1|localhost') { 'MEDIUM' } else { 'HIGH' }) 'Tampering' "Internet proxy is set: $($is.ProxyServer)" '' @('All browser traffic goes through this proxy. If you did not set it (VPN/tool), malware may be reading your traffic.') '' '' '' }
    if ($is.AutoConfigURL) { Add-Item 'MEDIUM' 'Tampering' "Proxy auto-config script is set: $($is.AutoConfigURL)" '' @('If you did not set this (school/work), it can redirect your traffic.') '' '' '' }
    if (-not ($is.ProxyEnable -eq 1) -and -not $is.AutoConfigURL) { Write-Ok 'No proxy set.' }
}
Invoke-Safe 'Browser shortcuts' {
    $shell = New-Object -ComObject WScript.Shell
    $places = @([Environment]::GetFolderPath('Desktop'), [Environment]::GetFolderPath('CommonDesktopDirectory'), [Environment]::GetFolderPath('StartMenu'), [Environment]::GetFolderPath('CommonStartMenu'), "$env:APPDATA\Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar")
    $n = 0
    foreach ($pl in $places) {
        if (-not $pl -or -not (Test-Path -LiteralPath $pl)) { continue }
        foreach ($lnk in @(Get-ChildItem -LiteralPath $pl -Filter *.lnk -Recurse -Depth 3 -File -ErrorAction SilentlyContinue)) {
            try { $sc = $shell.CreateShortcut($lnk.FullName) } catch { continue }
            if ("$($sc.TargetPath)" -notmatch '(?i)\\(chrome|msedge|brave|opera|launcher|firefox|vivaldi|discord|update)\.exe$') { continue }
            $n++
            if ("$($sc.Arguments)" -match '(?i)--load-extension|--remote-debugging|--disable-extensions-except|--proxy-server|https?://') {
                Add-Item 'HIGH' 'Tampering' "Browser shortcut changed: $($lnk.Name)" (Hide-Secrets "$($sc.TargetPath) $($sc.Arguments)") @('The shortcut starts the browser with an extra extension, debugging port, proxy or web page. Stealers do this to spy on the browser.') $lnk.FullName '' ''
            }
        }
    }
    Write-Ok "Browser shortcuts checked: $n"
}
Invoke-Safe 'Admin accounts' {
    $grp = Get-LocalGroup -SID 'S-1-5-32-544' -ErrorAction Stop
    $members = @(Get-LocalGroupMember -Group $grp -ErrorAction Stop)
    $Scan.admins = @($members | ForEach-Object { "$($_.Name) ($($_.PrincipalSource))" })
    Write-Info ("Administrators: " + ($Scan.admins -join ', '))
    foreach ($u in @(Get-LocalUser -ErrorAction Stop | Where-Object { $_.Enabled })) {
        $isAdm = @($members | Where-Object { "$($_.SID)" -eq "$($u.SID)" }).Count -gt 0
        $made = $null
        try { $made = (Get-Item -LiteralPath "$env:SystemDrive\Users\$($u.Name)" -ErrorAction Stop).CreationTime } catch { }
        if ($isAdm -and $u.Name -ne $env:USERNAME -and $made -and $made -gt (Get-Date).AddDays(-30)) {
            Add-Item 'MEDIUM' 'Tampering' "New administrator account: $($u.Name) (created $($made.ToString('yyyy-MM-dd')))" '' @('Remote-access malware sometimes adds a hidden admin user. If you do not know this account, tell staff.') '' '' ''
        }
        if ($isAdm -and $u.Name -match '(?i)^(support|admin1|helpdesk|system|defaultuser\d|sysadmin|user\$|.*\$)$' -and $u.Name -ne $env:USERNAME) {
            Add-Item 'MEDIUM' 'Tampering' "Suspicious administrator account name: $($u.Name)" '' @('Check if you know this account.') '' '' ''
        }
    }
}

# =====================================================================
#  VERDICT + REPORT
# =====================================================================
Write-Section 'Results' ''
$sorted = @($Script:Items | Sort-Object { $order[$_.level] })
$nCrit = @($sorted | Where-Object { $_.level -eq 'CRITICAL' }).Count
$nHigh = @($sorted | Where-Object { $_.level -eq 'HIGH' }).Count
$nMed  = @($sorted | Where-Object { $_.level -eq 'MEDIUM' }).Count
$verdict = $(if ($nCrit -gt 0) { 'THREATS FOUND - your PC is very likely infected' }
             elseif ($nHigh -gt 0) { 'DANGEROUS ITEMS FOUND - likely infected, check the items below' }
             elseif ($nMed -gt 0) { 'SUSPICIOUS ITEMS FOUND - probably fine, but check each one' }
             else { 'NO THREATS FOUND' })

if ($nCrit -gt 0 -or $nHigh -gt 0) {
    Add-Rec 'FIRST, from ANOTHER device (your phone): change your passwords - Discord, email/Google, Microsoft (Minecraft), and anything saved in your browser. Turn on 2-step verification. In Discord: Settings > Devices > Log out of all known devices.'
    Add-Rec 'Run "Microsoft Defender Offline scan": Windows Security > Virus & threat protection > Scan options > Microsoft Defender Offline scan. The PC restarts and scans before Windows loads (about 15 minutes).'
    Add-Rec 'The safest fix for a stealer or remote-access trojan is a clean reset: back up only your personal files (photos, documents, worlds - NOT .exe/.jar/.vbs files), then Settings > System > Recovery > Reset this PC > Remove everything.'
    Add-Rec 'Send this report to Solace staff if you want help reading it.'
}
if (@($sorted | Where-Object { "$($_.file)" -match '(?i)^[a-z]:\\Recovery\\' -and $_.level -in @('CRITICAL', 'HIGH') }).Count) { Add-Rec 'Malware is hiding in C:\Recovery. "Reset this PC" may bring it back. Do a CLEAN install instead: make a Windows USB with Microsoft''s Media Creation Tool on another PC, boot from it, delete the partitions on the Windows drive and install fresh.' }
if (@($sorted | Where-Object { $_.area -eq 'Process' -and $_.level -in @('CRITICAL', 'HIGH') -and ($_.reasons -join ' ') -match 'connected to:' }).Count) { Add-Rec 'A flagged program is CONNECTED to the internet right now (see "connected to:"). That can be someone controlling the PC. Unplug the internet / turn off Wi-Fi until the PC is cleaned, and do not log in to anything on this PC.' }
if (@($sorted | Where-Object { $_.area -eq 'Minecraft' -and $_.level -in @('CRITICAL', 'HIGH') }).Count) { Add-Rec 'Delete the flagged .jar files (and the whole instance they were in), then change your Microsoft/Minecraft password. Only download mods from Modrinth or CurseForge.' }
if (@($sorted | Where-Object { $_.area -eq 'Discord' -and $_.level -eq 'CRITICAL' }).Count) { Add-Rec 'Discord fix: uninstall Discord, delete %LOCALAPPDATA%\Discord and %APPDATA%\discord, reinstall from discord.com, then change your Discord password (this resets your token).' }
if (@($sorted | Where-Object { $_.level -in @('CRITICAL', 'HIGH', 'MEDIUM') -and $_.area -in @('Startup', 'Task', 'Service', 'File', 'Process', 'Content') }).Count) { Add-Rec 'For each flagged program: if you do not know it, upload its file to virustotal.com (or search its SHA256 there) to see what antivirus programs say. Do not run it again.' }
if ($nCrit + $nHigh + $nMed -eq 0) { Add-Rec 'Nothing suspicious was found. No scanner can promise a PC is 100% clean - keep Windows Update and Defender on, and only download mods from Modrinth or CurseForge.' }

switch -Regex ($verdict) {
    '^THREATS|^DANGEROUS' { Write-Host ''; Write-Host "  VERDICT: $verdict" -ForegroundColor Red }
    '^SUSPICIOUS' { Write-Host ''; Write-Host "  VERDICT: $verdict" -ForegroundColor Yellow }
    default { Write-Host ''; Write-Host "  VERDICT: $verdict" -ForegroundColor Green }
}
Write-Log 'VERDICT' $verdict
Write-Text ("  Critical: {0}   High: {1}   Medium: {2}" -f $nCrit, $nHigh, $nMed)

# ---------------- report ----------------
$sb = New-Object System.Text.StringBuilder
function Rpt([string]$t = '') { [void]$sb.AppendLine($t) }
function RptH([string]$t) { Rpt ''; Rpt $t.ToUpper(); Rpt ('=' * $t.Length) }
function Rpt-Item($it) {
    Rpt ("[{0}] {1}" -f $it.level, $it.name)
    if ($it.detail -and $it.detail -ne $it.file) { Rpt "    Details : $($it.detail)" }
    if ($it.file) { Rpt "    File    : $($it.file)" }
    if ($it.signer) { Rpt "    Signed  : $($it.signer)" }
    if ($it.sha) { Rpt "    SHA256  : $($it.sha)" }
    foreach ($w in $it.reasons) { if ($w) { Rpt "    - $w" } }
    Rpt ''
}

Rpt 'SOLACE SCANNER - REPORT'
Rpt "Version  : $ScriptVersion"
Rpt 'Made by  : Solace (NotEvilKitty) - solaceclient.com'
Rpt "Scan     : $Mode"
Rpt "Started  : $($Script:StartTime.ToString('yyyy-MM-dd HH:mm:ss'))"
Rpt "Finished : $((Get-Date).ToString('yyyy-MM-dd HH:mm:ss'))"
Rpt "Admin    : $(if ($Script:IsAdmin) { 'yes' } else { 'no (some checks were limited)' })"
Rpt ''
Rpt 'This scan is READ-ONLY. Nothing was deleted or changed by Solace Scanner.'
Rpt 'Privacy: no passwords, tokens, cookies, browser data or file contents are in this report.'
Rpt 'Command lines are shown with secrets masked (***). User folder paths are shortened to %USERPROFILE%.'
Rpt ''
Rpt "VERDICT: $verdict"
Rpt ("Critical: {0}   High: {1}   Medium: {2}" -f $nCrit, $nHigh, $nMed)
Rpt ''
Rpt 'How to read this: CRITICAL = known threat or stealer behaviour. HIGH = very likely malicious.'
Rpt 'MEDIUM = unusual, often harmless but worth checking. Paste a SHA256 into virustotal.com to check a file.'

RptH 'What to do'
$i = 1; foreach ($r in $Script:Recs) { Rpt "$i. $r"; $i++ }
if ($Script:Recs.Count -eq 0) { Rpt 'Nothing to do.' }

RptH 'Threats and suspicious items'
if ($sorted.Count -eq 0) { Rpt 'None found.' }
foreach ($area in @('Defender', 'Discord', 'Content', 'Minecraft', 'Startup', 'Task', 'Service', 'Process', 'File', 'Tampering', 'Security')) {
    $sel = @($sorted | Where-Object { $_.area -eq $area })
    if ($sel.Count -eq 0) { continue }
    $title = switch ($area) { 'Content' { 'Found by Solace deep scan (file contents)' } 'Defender' { 'Microsoft Defender detections' } 'Discord' { 'Discord' } 'Minecraft' { 'Minecraft mods / clients' } 'Startup' { 'Starts with Windows' } 'Task' { 'Scheduled tasks' } 'Service' { 'Services' } 'Process' { 'Running programs' } 'File' { 'Files in hiding places' } 'Tampering' { 'System tampering' } 'Security' { 'Security settings' } }
    Rpt ''
    Rpt "--- $title ---"
    foreach ($it in $sel) { Rpt-Item $it }
}

RptH '1. Security status'
foreach ($a in @(NotNull $Scan.av)) { Rpt "Antivirus : $($a.name) - $(if ($a.enabled) { 'on' } else { 'OFF' })$(if (-not $a.upToDate) { ', out of date' })" }
if ($Scan.defender) {
    $dd = $Scan.defender
    Rpt "Defender  : mode $($dd.running), antivirus $(if ($dd.av) { 'on' } else { 'off' }), real-time $(if ($dd.rtp) { 'on' } else { 'off' }), tamper protection $(if ($dd.tamper) { 'on' } else { 'off' })"
    Rpt "            definitions $(if ($dd.sigAgeDays -lt 10000) { "$($dd.sigDate) ($($dd.sigAgeDays) days old)" } else { 'n/a' }), last quick scan $($dd.lastQuick), last full scan $($dd.lastFull)"
}
if ($null -ne $Scan.exclusions) { Rpt "Defender exclusions: $(if (@($Scan.exclusions).Count) { $Scan.exclusions -join '; ' } else { 'none' })" }

RptH '2. Defender scan'
Rpt "Scan      : $($Scan.defScan)"
if (@($Scan.detections).Count -eq 0) { Rpt 'Detections (last 60 days): none' }
foreach ($d in @($Scan.detections)) { Rpt "$($d.time)  $($d.name) (severity $($d.severity)) - $($d.action)$(if ($d.files) { ' - ' + ($d.files -join '; ') })" }

RptH '3. Starts with Windows (all entries)'
foreach ($a in @($Scan.autostart | Sort-Object { $_.source }, { $_.name })) {
    $lv = $(if ($a.level -eq 'OK') { 'ok' } else { $a.level })
    Rpt ("[{0,-6}] {1} ({2})" -f $lv, $a.name, $a.source)
    Rpt ("         {0}{1}" -f $a.cmd, $(if ($a.m.signer) { "  | signed: $($a.m.signer)" } elseif ($a.m.sig) { "  | $($a.m.sig)" } else { '' }))
}
if ($Scan.autostart.Count -eq 0) { Rpt 'None found.' }

RptH '4. Other checks'
Rpt "Scheduled task actions checked : $($Scan.tasksChecked)"
Rpt "Services checked               : $($Scan.servicesChecked)"
Rpt "Running programs checked       : $($Scan.procChecked)"
Rpt "Discord                        : $(if (@($Scan.discord).Count) { $Scan.discord -join '; ' } else { 'not installed' })"
Rpt "Minecraft .jar files checked   : $($Scan.jarsScanned)$(if ($Scan.jarErrors) { " ($($Scan.jarErrors) could not be read)" })"
foreach ($jf in @($Scan.jarFlagged | Where-Object { $_.level -eq 'LOW' })) { Rpt "    low-risk signs only: $($jf.path) [$($jf.ids)] (normal for account/IP tools; listed for staff)" }
Rpt "Solace deep scan               : $($Scan.deep)"
Rpt "Program/script files checked   : $($Scan.filesChecked)$(if ($Scan.sigLimitHit) { ' (limit reached)' })"
Rpt "Hosts file custom entries      : $($Scan.hosts)"
if ($Scan.admins) { Rpt "Administrator accounts         : $($Scan.admins -join ', ')" }
if ($Script:Skipped.Count) { Rpt ''; Rpt 'Checks that could not finish:'; foreach ($s in $Script:Skipped) { Rpt "  - $s" } }

RptH 'What this scanner can and cannot do'
Rpt 'It checks the places and tricks real malware uses, and asks Microsoft Defender to scan.'
Rpt 'It cannot see malware that hides perfectly (rootkits) or brand-new malware with no known signs.'
Rpt '"No threats found" means nothing was found - not a 100% guarantee.'
Rpt 'It never deletes anything. To remove threats use Defender (or your antivirus), or reset the PC.'

# ---- end log ----
Write-Log 'END' ("Run finished. Time: {0} min. Items: critical {1}, high {2}, medium {3}" -f [math]::Round(((Get-Date) - $Script:StartTime).TotalMinutes, 1), $nCrit, $nHigh, $nMed)
$errs = @($Error)
if ($errs.Count) {
    Write-Log 'DEBUG' ("PowerShell recorded {0} error(s). Most are normal (missing folders, locked files). Newest first:" -f $errs.Count)
    $seenE = @{}
    foreach ($e in ($errs | Select-Object -First 120)) {
        $ln = $(if ($e.InvocationInfo) { $e.InvocationInfo.ScriptLineNumber } else { 0 })
        $key = "$ln|$(Get-ErrMsg $e)"; if ($seenE.ContainsKey($key)) { continue }; $seenE[$key] = 1
        Write-Log 'DEBUG' ("  line {0}: {1}" -f $ln, (Get-ErrMsg $e))
    }
}
Rpt ''
RptH 'Detailed run log (for Solace staff / debugging)'
foreach ($l in $Script:LogLines) { Rpt $l }
$saved = $false
if ($Script:LogPath) {
    try { [IO.File]::WriteAllText($Script:LogPath, $sb.ToString(), $Script:Utf8NoBom); $saved = $true } catch { Write-Bad "Could not save the report: $(Get-ErrMsg $_)" }
}

Write-Host ''
if ($saved) {
    Write-Host '  Report saved on your Desktop:' -ForegroundColor White
    Write-Host "    $ReportName" -ForegroundColor Yellow
    Write-Host '  Send it to Solace staff if you need help.' -ForegroundColor White
}
if (($nCrit -gt 0 -or $nHigh -gt 0) -and $Script:DefenderActive -and $Script:IsAdmin) {
    Write-Host ''
    Write-Host '  Microsoft Defender Offline scan can remove threats that hide while Windows runs.' -ForegroundColor White
    Write-Host '  It RESTARTS the PC right away and takes about 15 minutes. Save your work first.' -ForegroundColor Yellow
    if (Ask-YesNo 'Start Microsoft Defender Offline scan now? (PC will restart)' $false) {
        if (Ask-YesNo 'Are you sure? Save and close everything first.' $false) {
            try { Start-MpWDOScan -ErrorAction Stop; Write-Ok 'Offline scan scheduled - the PC will restart.' } catch { Write-Bad "Could not start the offline scan: $(Get-ErrMsg $_)" }
        }
    }
}
Write-Host ''
[void](Read-Host '  Press Enter to close this window')
