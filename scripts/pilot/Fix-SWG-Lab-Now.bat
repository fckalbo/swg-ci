@echo off
:: Optional repair — product path is Setup-SWG-Agent.bat
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command ^
  "$dir='C:\Program Files\AI-SWG'; $common=Join-Path $dir 'SWG-Agent-Common.ps1'; if (-not (Test-Path $common)) { Write-Host 'Run Setup-SWG-Agent.bat first!' -ForegroundColor Red; exit 1 }; ^
   . $common; Set-SWGProxyForUserAndMachine | Out-Null; ^
   $svc=Get-Service SWGAgent -ErrorAction SilentlyContinue; if (-not $svc) { Install-SWGWindowsService -BinPath (Join-Path $dir 'SWG-Agent-Service.exe') } elseif ($svc.Status -ne 'Running') { Start-Service SWGAgent }; ^
   if (-not (Get-Process SWG-Agent -ErrorAction SilentlyContinue)) { Start-SWGTrayNow -AgentExe (Join-Path $dir 'SWG-Agent.exe') | Out-Null }; ^
   $env:PILOT_STATE_DIR='C:\ProgramData\AI-SWG\pilot'; & (Join-Path $dir 'SWG-Agent-CLI.exe') heartbeat; & (Join-Path $dir 'SWG-Agent-CLI.exe') status; ^
   Write-SWGAgentReady (Test-SWGAgentReady)"
pause
