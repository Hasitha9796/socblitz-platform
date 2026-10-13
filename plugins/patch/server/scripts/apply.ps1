# SocBlitz patch apply (Windows) through the Windows Update Agent COM API.
# Args file (argv[0], JSON): {"mode":"all"|"security"|"selected", "packages":["<UpdateID>",...]}
# (package names on Windows are the WUA UpdateIDs the scan reported.)
# Prints ONE JSON document: { ok, rc, pkg_manager, installed:[{name,from,to}], failed:[name], reboot_required, log }
param([string]$ArgsFile = "")
$ErrorActionPreference = "Continue"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$mode = "security"; $selected = @()
if ($ArgsFile -and (Test-Path $ArgsFile)) {
  try { $a = Get-Content $ArgsFile -Raw | ConvertFrom-Json; if ($a.mode) { $mode = [string]$a.mode }; if ($a.packages) { $selected = @($a.packages | ForEach-Object { [string]$_ }) } } catch {}
}
$log = New-Object System.Text.StringBuilder
$installed = New-Object System.Collections.ArrayList
$failed = New-Object System.Collections.ArrayList
$rc = 0; $reboot = $false
function L($m) { [void]$log.AppendLine($m) }

try {
  $session = New-Object -ComObject Microsoft.Update.Session
  $session.ClientApplicationID = "SocBlitz Patch Management"
  $searcher = $session.CreateUpdateSearcher()
  $result = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
  $coll = New-Object -ComObject Microsoft.Update.UpdateColl
  foreach ($u in $result.Updates) {
    $cats = @(); foreach ($c in $u.Categories) { $cats += $c.Name }
    $sec = ($cats -contains "Security Updates") -or ($cats -contains "Critical Updates") -or ($u.MsrcSeverity -and $u.MsrcSeverity -ne "")
    $take = $false
    switch ($mode) {
      "all" { $take = $true }
      "security" { $take = $sec }
      "selected" { $take = $selected -contains $u.Identity.UpdateID }
    }
    if (-not $take) { continue }
    if (-not $u.EulaAccepted) { try { $u.AcceptEula() } catch {} }
    [void]$coll.Add($u)
    L ("selected: " + $u.Title)
  }
  if ($coll.Count -eq 0) {
    L "nothing to install"
    if ($mode -eq "selected") { foreach ($s in $selected) { [void]$failed.Add($s) }; $rc = 3 }
  } else {
    $toDl = New-Object -ComObject Microsoft.Update.UpdateColl
    foreach ($u in $coll) { if (-not $u.IsDownloaded) { [void]$toDl.Add($u) } }
    if ($toDl.Count -gt 0) {
      $dl = $session.CreateUpdateDownloader(); $dl.Updates = $toDl
      $dr = $dl.Download()
      L ("download result: " + $dr.ResultCode + " hresult " + $dr.HResult)
    }
    $toInst = New-Object -ComObject Microsoft.Update.UpdateColl
    foreach ($u in $coll) { if ($u.IsDownloaded) { [void]$toInst.Add($u) } else { [void]$failed.Add($u.Identity.UpdateID); L ("not downloaded: " + $u.Title) } }
    if ($toInst.Count -gt 0) {
      $inst = $session.CreateUpdateInstaller(); $inst.Updates = $toInst
      $ir = $inst.Install()
      L ("install result: " + $ir.ResultCode + " hresult " + $ir.HResult + " reboot " + $ir.RebootRequired)
      if ($ir.RebootRequired) { $reboot = $true }
      for ($i = 0; $i -lt $toInst.Count; $i++) {
        $u = $toInst.Item($i); $r = $ir.GetUpdateResult($i)
        # 2 = Succeeded, 3 = SucceededWithErrors, 4 = Failed, 5 = Aborted
        if ($r.ResultCode -eq 2 -or $r.ResultCode -eq 3) {
          [void]$installed.Add([ordered]@{ name = $u.Identity.UpdateID; from = ""; to = [string]$u.Title })
          if ($r.RebootRequired) { $reboot = $true }
        } else {
          [void]$failed.Add($u.Identity.UpdateID); L ("failed: " + $u.Title + " code " + $r.ResultCode + " hresult " + $r.HResult)
        }
      }
      if ($ir.ResultCode -ne 2 -and $ir.ResultCode -ne 3) { $rc = 1 }
    } else { $rc = 1 }
  }
} catch {
  L ("error: " + $_.Exception.Message); $rc = 1
}
if ($failed.Count -gt 0 -and $rc -eq 0) { $rc = 1 }
try { $si = New-Object -ComObject Microsoft.Update.SystemInfo; if ($si.RebootRequired) { $reboot = $true } } catch {}
$s = $log.ToString(); if ($s.Length -gt 6000) { $s = $s.Substring($s.Length - 6000) }
[ordered]@{ ok = ($rc -eq 0); rc = $rc; pkg_manager = "windows-update"; installed = $installed.ToArray(); failed = $failed.ToArray(); reboot_required = $reboot; log = $s } | ConvertTo-Json -Depth 5 -Compress
