# SocBlitz patch management: reboot the endpoint after a short delay. Args: {"delay_seconds": 60}
param([string]$ArgsFile = "")
$d = 60
if ($ArgsFile -and (Test-Path $ArgsFile)) { try { $a = Get-Content $ArgsFile -Raw | ConvertFrom-Json; if ($a.delay_seconds) { $d = [int]$a.delay_seconds } } catch {} }
& shutdown.exe /r /t $d /c "SocBlitz patch management reboot" /d p:2:17 | Out-Null
$ok = ($LASTEXITCODE -eq 0)
[ordered]@{ ok = $ok; scheduled_in_seconds = $d; rc = $LASTEXITCODE } | ConvertTo-Json -Compress
