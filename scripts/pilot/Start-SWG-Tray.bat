@echo off
:: Double-click this file. Do NOT use Run as administrator — Win11 hides elevated tray icons.
set "PILOT_STATE_DIR=C:\ProgramData\AI-SWG\pilot"
if not exist "%~dp0SWG-Agent.exe" (
  echo Missing SWG-Agent.exe
  pause
  exit /b 1
)
echo open> "%PILOT_STATE_DIR%\user\open-ui"
start "" "%~dp0SWG-Agent.exe"
echo Amastan tray started. If you do not see the icon, open the ^ overflow next to the clock.
echo The Agent Troubleshooting window should also open.
timeout /t 4 >nul
