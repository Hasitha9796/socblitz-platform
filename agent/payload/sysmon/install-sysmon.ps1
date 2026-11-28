<#
.SYNOPSIS
  Installs Microsoft Sysmon for SocBlitz Agent process-level monitoring, and makes
  the agent collect its event channel.

.DESCRIPTION
  Run by the SocBlitz Agent MSI, and usable on its own on a host that already has an
  agent. Run elevated, with socblitz-sysmon-config.xml next to this script:

      .\install-sysmon.ps1 -RestartAgent
      .\install-sysmon.ps1 -Source \\fileserver\tools\Sysmon.zip -RestartAgent
      .\install-sysmon.ps1 -Uninstall -RestartAgent

  Sysmon is fetched from Microsoft at install time, not shipped in the SocBlitz
  package: the Sysinternals licence does not allow redistributing it. Hosts
  without internet access need -Source (SOCBLITZ_SYSMON_SOURCE on the MSI), pointing
  at Microsoft's Sysmon.zip or an extracted copy on a share or local disk. The
  signature is checked wherever the file came from.

  A Sysmon this script did not install keeps its binary and config, unless
  -TakeOver is given. Its channel is still collected. Safe to re-run.

  Exit code 0 = Sysmon present and the channel configured. On failure the agent
  still works, and a warning goes to the Application log (source "SocBlitz Agent",
  event 901), so rule 101010 tells the SOC which host needs attention. The log
  is <agent dir>\socblitz-sysmon\install.log.
#>
[CmdletBinding()]
param(
  [string]$Source = 'https://download.sysinternals.com/files/Sysmon.zip',
  [string]$ConfigPath = '',
  [string]$AgentDir = '',
  [switch]$RestartAgent,
  [switch]$TakeOver,
  [switch]$Uninstall
)

$ErrorActionPreference = 'Stop'
$Script:Channel = 'Microsoft-Windows-Sysmon/Operational'
$Script:RegKey = 'HKLM:\SOFTWARE\SocBlitz\Agent\Sysmon'
$Script:BlockBegin = '<!-- SocBlitz Sysmon collection (install-sysmon.ps1) -->'
$Script:BlockEnd = '<!-- end SocBlitz Sysmon collection -->'
$Script:LogFile = $null
$Script:ChannelBytes = 268435456   # 256 MB, Sysmon's default is 64 MB
$Script:ProcessTimeoutSec = 180

function Write-Log([string]$Message) {
  $line = '{0} {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Message
  Write-Host $line
  if ($Script:LogFile) { Add-Content -LiteralPath $Script:LogFile -Value $line -ErrorAction SilentlyContinue }
}

# Pure text edit, kept separate so it can be tested off Windows. Returns $null
# when the channel is already collected.
function Add-SysmonLocalfile([string]$Conf) {
  $noComments = [regex]::Replace($Conf, '<!--.*?-->', '', 'Singleline')
  if ($noComments -match ('<location>\s*' + [regex]::Escape($Script:Channel) + '\s*</location>')) { return $null }
  $at = $Conf.LastIndexOf('</ossec_config>')
  if ($at -lt 0) { throw 'ossec.conf has no closing </ossec_config>' }
  $nl = "`r`n"
  $block = "  $($Script:BlockBegin)$nl  <localfile>$nl    <location>$($Script:Channel)</location>$nl" +
           "    <log_format>eventchannel</log_format>$nl  </localfile>$nl  $($Script:BlockEnd)$nl$nl"
  return $Conf.Insert($at, $block)
}

function Remove-SysmonLocalfile([string]$Conf) {
  $pattern = '[ \t]*' + [regex]::Escape($Script:BlockBegin) + '.*?' + [regex]::Escape($Script:BlockEnd) + '(\r?\n){0,2}'
  return [regex]::Replace($Conf, $pattern, '', 'Singleline')
}

# ossec.conf must stay BOM-free; Set-Content -Encoding UTF8 would add one on
# Windows PowerShell. Writing in place keeps the file's restricted ACL.
function Write-TextFile([string]$Path, [string]$Text) {
  [IO.File]::WriteAllText($Path, $Text, (New-Object Text.UTF8Encoding($false)))
}

function Invoke-Bounded([string]$Exe, [string[]]$Arguments) {
  $p = Start-Process -FilePath $Exe -ArgumentList $Arguments -PassThru -WindowStyle Hidden
  $null = $p.Handle   # without this, ExitCode stays empty on a -PassThru process
  if (-not $p.WaitForExit($Script:ProcessTimeoutSec * 1000)) {
    $p.Kill()
    throw "$Exe did not finish within $($Script:ProcessTimeoutSec)s"
  }
  return $p.ExitCode
}

function Get-AgentDir {
  if ($AgentDir) { return $AgentDir.TrimEnd('\') }
  $svc = Get-CimInstance Win32_Service -Filter "Name='WazuhSvc'" -ErrorAction SilentlyContinue
  if ($svc -and $svc.PathName) {
    return (Split-Path -Parent ($svc.PathName -replace '^"([^"]+)".*$', '$1'))
  }
  foreach ($d in @("${env:ProgramFiles(x86)}\ossec-agent", "$env:ProgramFiles\ossec-agent")) {
    if (Test-Path -LiteralPath (Join-Path $d 'ossec.conf')) { return $d }
  }
  return $null
}

function Get-SysmonService {
  foreach ($n in 'Sysmon64', 'Sysmon64a', 'Sysmon') {
    $s = Get-CimInstance Win32_Service -Filter "Name='$n'" -ErrorAction SilentlyContinue
    if ($s) { return $s }
  }
  return $null
}

function Get-SysmonExeName {
  $arch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
  switch ($arch) {
    'AMD64' { return 'Sysmon64.exe' }
    'ARM64' { return 'Sysmon64a.exe' }
    default { return 'Sysmon.exe' }
  }
}

function Assert-MicrosoftSigned([string]$Path) {
  $sig = Get-AuthenticodeSignature -LiteralPath $Path
  if ($sig.Status -ne 'Valid') { throw "signature on $Path is $($sig.Status): $($sig.StatusMessage)" }
  if ($sig.SignerCertificate.Subject -notmatch '(^|,\s*)O=Microsoft Corporation(,|$)') {
    throw "$Path is signed by '$($sig.SignerCertificate.Subject)', not Microsoft"
  }
}

# Puts a signature-checked Sysmon executable in $WorkDir and returns its path.
function Get-SysmonBinary([string]$WorkDir) {
  $exeName = Get-SysmonExeName
  $staging = Join-Path $WorkDir 'download'
  if (Test-Path -LiteralPath $staging) { Remove-Item -LiteralPath $staging -Recurse -Force }
  New-Item -ItemType Directory -Path $staging | Out-Null
  $src = $Source

  if ($src -match '^https?://') {
    $zip = Join-Path $staging 'Sysmon.zip'
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $ProgressPreference = 'SilentlyContinue'
    for ($try = 1; ; $try++) {
      try {
        Write-Log "downloading $src (attempt $try)"
        Invoke-WebRequest -Uri $src -OutFile $zip -UseBasicParsing -TimeoutSec 120
        break
      } catch {
        if ($try -ge 2) { throw "download failed: $($_.Exception.Message)" }
        Start-Sleep -Seconds 5
      }
    }
    $src = $zip
  }

  if (Test-Path -LiteralPath $src -PathType Container) {
    $candidate = Join-Path $src $exeName
  } elseif ($src -match '\.zip$') {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $extract = Join-Path $staging 'x'
    [IO.Compression.ZipFile]::ExtractToDirectory($src, $extract)
    $candidate = Join-Path $extract $exeName
  } else {
    $candidate = $src
  }
  if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) { throw "$exeName not found in $Source" }

  # Copy first and check the copy: a share can change between check and run.
  $exe = Join-Path $staging $exeName
  if ($candidate -ne $exe) { Copy-Item -LiteralPath $candidate -Destination $exe -Force }
  Assert-MicrosoftSigned $exe
  return $exe
}

function Set-AgentConfig([string]$Dir) {
  if (-not $Dir) { Write-Log 'no agent found; skipping ossec.conf'; return $false }
  $path = Join-Path $Dir 'ossec.conf'
  if (-not (Test-Path -LiteralPath $path)) { Write-Log "$path not found; skipping"; return $false }
  $new = Add-SysmonLocalfile ([IO.File]::ReadAllText($path))
  if ($null -eq $new) { Write-Log 'agent already collects the Sysmon channel'; return $false }
  Write-TextFile $path $new
  Write-Log 'added the Sysmon channel to ossec.conf'
  return $true
}

function Restart-AgentIfRunning {
  $svc = Get-Service -Name WazuhSvc -ErrorAction SilentlyContinue
  if ($svc -and $svc.Status -eq 'Running') {
    Restart-Service -Name WazuhSvc -Force
    Write-Log 'agent restarted'
  } else {
    Write-Log 'agent is not running; it picks the channel up when it starts'
  }
}

function Set-Marker([string]$ConfigHash) {
  New-Item -Path $Script:RegKey -Force | Out-Null
  Set-ItemProperty -Path $Script:RegKey -Name Managed -Value 1 -Type DWord
  Set-ItemProperty -Path $Script:RegKey -Name ConfigSha256 -Value $ConfigHash
}

function Install-Sysmon([string]$WorkDir, [string]$Dir) {
  $build = [Environment]::OSVersion.Version
  if ($build.Major -lt 10) { throw "Sysmon needs Windows 10 / Server 2016 or newer, this host is $build" }

  $cfg = if ($ConfigPath) { $ConfigPath } else { Join-Path $PSScriptRoot 'socblitz-sysmon-config.xml' }
  if (-not (Test-Path -LiteralPath $cfg)) { throw "config not found: $cfg" }
  $stored = Join-Path $WorkDir 'socblitz-sysmon-config.xml'
  if ((Resolve-Path -LiteralPath $cfg).Path -ne $stored) { Copy-Item -LiteralPath $cfg -Destination $stored -Force }
  $hash = (Get-FileHash -LiteralPath $stored -Algorithm SHA256).Hash

  $marker = Get-ItemProperty -Path $Script:RegKey -ErrorAction SilentlyContinue
  $managed = ($marker -and $marker.Managed -eq 1) -or $TakeOver
  $svc = Get-SysmonService

  if ($svc -and -not $managed) {
    Write-Log "existing $($svc.Name) service was not installed by SocBlitz; leaving its binary and config alone (-TakeOver overrides)"
  } elseif ($svc) {
    if ($TakeOver -or $marker.ConfigSha256 -ne $hash) {
      $exe = $svc.PathName -replace '^"([^"]+)".*$', '$1'
      if (-not (Test-Path -LiteralPath $exe)) { $exe = Join-Path $env:windir "$($svc.Name).exe" }
      Write-Log "updating the config of $($svc.Name)"
      $code = Invoke-Bounded $exe @('-accepteula', '-c', "`"$stored`"")
      if ($code -ne 0) { throw "sysmon -c returned $code" }
      Set-Marker $hash
    } else {
      Write-Log "$($svc.Name) already runs the current config"
    }
  } else {
    $exe = Get-SysmonBinary $WorkDir
    Write-Log "installing $exe"
    $code = Invoke-Bounded $exe @('-accepteula', '-i', "`"$stored`"")
    if ($code -ne 0) { throw "sysmon -i returned $code" }
    Set-Marker $hash
    Remove-Item -LiteralPath (Join-Path $WorkDir 'download') -Recurse -Force -ErrorAction SilentlyContinue
  }

  $svc = Get-SysmonService
  if (-not $svc -or $svc.State -ne 'Running') { throw 'the Sysmon service is not running after installation' }
  & "$env:SystemRoot\System32\wevtutil.exe" sl $Script:Channel "/ms:$($Script:ChannelBytes)"
  Write-Log "$($svc.Name) running"

  if ((Set-AgentConfig $Dir) -and $RestartAgent) { Restart-AgentIfRunning }
}

function Uninstall-Sysmon([string]$Dir) {
  $marker = Get-ItemProperty -Path $Script:RegKey -ErrorAction SilentlyContinue
  if (-not ($marker -and $marker.Managed -eq 1) -and -not $TakeOver) {
    Write-Log 'Sysmon was not installed by SocBlitz; leaving it in place'
    return
  }
  $svc = Get-SysmonService
  if ($svc) {
    $exe = $svc.PathName -replace '^"([^"]+)".*$', '$1'
    if (-not (Test-Path -LiteralPath $exe)) { $exe = Join-Path $env:windir "$($svc.Name).exe" }
    $code = Invoke-Bounded $exe @('-u')
    if ($code -ne 0) { throw "sysmon -u returned $code" }
    Write-Log 'Sysmon removed'
  }
  Remove-Item -Path $Script:RegKey -Recurse -Force -ErrorAction SilentlyContinue

  if ($Dir -and (Test-Path -LiteralPath (Join-Path $Dir 'ossec.conf'))) {
    $path = Join-Path $Dir 'ossec.conf'
    $old = [IO.File]::ReadAllText($path)
    $new = Remove-SysmonLocalfile $old
    if ($new -ne $old) {
      Write-TextFile $path $new
      Write-Log 'removed the Sysmon channel from ossec.conf'
      if ($RestartAgent) { Restart-AgentIfRunning }
    }
  }
}

function Invoke-Main {
  $identity = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
  if (-not $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'Run this from an elevated PowerShell.'
    return 1
  }

  # Under the agent's folder (or Program Files), never %TEMP% or ProgramData:
  # a Sysmon binary runs from here as SYSTEM, so users must not be able to write.
  $dir = Get-AgentDir
  $work = if ($dir) { Join-Path $dir 'socblitz-sysmon' } else { Join-Path $env:ProgramFiles 'SocBlitz\Sysmon' }
  New-Item -ItemType Directory -Path $work -Force | Out-Null
  $Script:LogFile = Join-Path $work 'install.log'

  try {
    if ($Uninstall) { $null = Uninstall-Sysmon $dir } else { $null = Install-Sysmon $work $dir }
    return 0
  } catch {
    $msg = "Sysmon deployment failed: $($_.Exception.Message)"
    Write-Log $msg
    & "$env:SystemRoot\System32\eventcreate.exe" /ID 901 /L APPLICATION /T WARNING /SO 'SocBlitz Agent' /D $msg 2>&1 | Out-Null
    return 1
  }
}

if ($MyInvocation.InvocationName -ne '.') { exit (Invoke-Main) }
