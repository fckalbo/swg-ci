@echo off
:: Right-click -> Run as administrator. Arguments go to Uninstall-SWG-Agent.ps1 (-PurgeState, -NoPause).
:: Run this .bat, not the .ps1: the default Restricted execution policy refuses the .ps1 on its own.
:: The .ps1 deletes C:\Program Files\AI-SWG, where this file usually is, and cmd reads a batch file
:: from disk one line at a time. So this file first copies itself to %TEMP% and hands over to the
:: copy (no CALL: cmd never comes back to this file). The copy runs the .ps1 from this folder and
:: returns its exit code: 0 = uninstalled, 1 = failed or something could not be removed.
:: Wait rule: after a failure the window waits up to 10 minutes (or a key) so a person who
:: double-clicked can read the "Could not remove" list. No wait after a success, with -NoPause
:: (spelled out in full), or as SYSTEM (USERNAME is COMPUTERNAME$: Intune, GPO startup scripts, most
:: RMM tools). timeout also gives up at once when its input is not a console (redirected or piped).
:: Limit: an unattended run under a user account whose input is still a console waits up to 10
:: minutes; pass -NoPause there.
:: Bitness: a 32-bit parent (the Intune agent, some RMM tools) starts a 32-bit cmd, whose System32
:: is really SysWOW64 and whose PowerShell sees the 32-bit registry view. Sysnative exists only
:: there and reaches the 64-bit Windows PowerShell; elsewhere System32 is already the native one.
if /i not "%~nx0"=="Uninstall-SWG-Agent-run.bat" (
  set "SWG_UNINSTALL_FROM=%~dp0"
  copy /y "%~f0" "%TEMP%\Uninstall-SWG-Agent-run.bat" >nul || exit /b 1
  "%TEMP%\Uninstall-SWG-Agent-run.bat" %*
)
if not defined SWG_UNINSTALL_FROM exit /b 1
set "SWG_PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if exist "%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe" set "SWG_PS=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
"%SWG_PS%" -NoProfile -ExecutionPolicy Bypass -File "%SWG_UNINSTALL_FROM%Uninstall-SWG-Agent.ps1" %*
set "SWG_UNINSTALL_RC=%errorlevel%"
set "SWG_PS="
set "SWG_UNINSTALL_FROM="
set "SWG_UNINSTALL_WAIT=1"
if "%SWG_UNINSTALL_RC%"=="0" set "SWG_UNINSTALL_WAIT="
if /i "%USERNAME%"=="%COMPUTERNAME%$" set "SWG_UNINSTALL_WAIT="
for %%A in (%*) do if /i "%%~A"=="-NoPause" set "SWG_UNINSTALL_WAIT="
if defined SWG_UNINSTALL_WAIT timeout /t 600 2>nul
set "SWG_UNINSTALL_WAIT="
exit /b %SWG_UNINSTALL_RC%
