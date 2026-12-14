@echo off
:: Usage: Enroll-SWG-Agent.bat YOUR_ENROLLMENT_CODE SERVER_URL
:: Lab:   Enroll-SWG-Agent.bat CODE http://192.168.122.79:8010
:: Never enroll against 192.168.122.78 or Admin UI :8080.
if "%~1"=="" goto usage
if "%~2"=="" goto usage
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Enroll-SWG-Agent.ps1" -Code "%~1" -Server "%~2"
pause
goto :eof
:usage
echo Usage: Enroll-SWG-Agent.bat ENROLLMENT_CODE SERVER_URL
echo Lab example: Enroll-SWG-Agent.bat YOUR_CODE http://192.168.122.79:8010
pause
exit /b 1
