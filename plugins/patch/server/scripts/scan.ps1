# SocBlitz patch scan (Windows). Prints ONE JSON document on stdout, same shape as
# scan.sh. Uses the Windows Update Agent COM API directly (no PSWindowsUpdate
# module needed), which is what Windows itself uses; runs as SYSTEM under the
# SocBlitz Forensics client. The first search on a box can take a few minutes.
# Args file (argv[0], JSON): {"refresh": true|false}  (online search vs cached)
param([string]$ArgsFile = "")
$ErrorActionPreference = "Continue"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$errors = New-Object System.Collections.ArrayList
$updates = New-Object System.Collections.ArrayList
$refresh = $true
if ($ArgsFile -and (Test-Path $ArgsFile)) {
  try { $a = Get-Content $ArgsFile -Raw | ConvertFrom-Json; if ($a.PSObject.Properties['refresh'] -and $a.refresh -eq $false) { $refresh = $false } } catch {}
}

$os = Get-CimInstance Win32_OperatingSystem
$lastBoot = $os.LastBootUpTime.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
$uptime = [int]((Get-Date).ToUniversalTime() - $os.LastBootUpTime.ToUniversalTime()).TotalSeconds

try {
  $session = New-Object -ComObject Microsoft.Update.Session
  $session.ClientApplicationID = "SocBlitz Patch Management"
  $searcher = $session.CreateUpdateSearcher()
  $searcher.Online = $refresh
  $result = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
  foreach ($u in $result.Updates) {
    $cats = @(); foreach ($c in $u.Categories) { $cats += $c.Name }
    $kb = ""; if ($u.KBArticleIDs.Count -gt 0) { $kb = "KB" + $u.KBArticleIDs.Item(0) }
    $sec = ($cats -contains "Security Updates") -or ($cats -contains "Critical Updates") -or ($u.MsrcSeverity -and $u.MsrcSeverity -ne "")
    $cves = @(); try { foreach ($c in $u.CveIDs) { $cves += $c } } catch {}
    [void]$updates.Add([ordered]@{
      name = $u.Identity.UpdateID
      current = ""
      candidate = [string]$u.Identity.RevisionNumber
      security = [bool]$sec
      source = "windows-update"
      arch = $env:PROCESSOR_ARCHITECTURE
      title = [string]$u.Title
      kb = $kb
      severity = [string]$u.MsrcSeverity
      categories = $cats
      cves = $cves
      size = [long]$u.MaxDownloadSize
      downloaded = [bool]$u.IsDownloaded
      reboot_behaviour = [int]$u.InstallationBehavior.RebootBehavior
    })
  }
} catch {
  [void]$errors.Add("Windows Update search failed: " + $_.Exception.Message)
}

# Pending reboot: WUA flag, CBS, pending file renames
$reboot = $false; $why = @()
try { $si = New-Object -ComObject Microsoft.Update.SystemInfo; if ($si.RebootRequired) { $reboot = $true; $why += "Windows Update" } } catch {}
if (Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending") { $reboot = $true; $why += "Component Based Servicing" }
if (Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired") { $reboot = $true; $why += "Auto Update" }
try { $pfr = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager" -Name PendingFileRenameOperations -ErrorAction SilentlyContinue).PendingFileRenameOperations; if ($pfr) { $reboot = $true; $why += "pending file renames" } } catch {}

$doc = [ordered]@{
  os = "windows"
  distro = [string]$os.Caption + " " + [string]$os.Version
  kernel = [string]$os.Version
  pkg_manager = "windows-update"
  reboot_required = $reboot
  reboot_reason = ($why -join ", ")
  last_boot = $lastBoot
  uptime_seconds = $uptime
  updates = $updates.ToArray()
  errors = $errors.ToArray()
}
$doc | ConvertTo-Json -Depth 6 -Compress
