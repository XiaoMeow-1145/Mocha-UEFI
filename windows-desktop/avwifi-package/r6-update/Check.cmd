@echo off
setlocal
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -File "%~dp0Update.ps1" -Mode Check
set "result=%ERRORLEVEL%"
echo.
echo Read-only check exit code: %result%
echo Photograph the complete output. Read DESKTOP.md before making any changes.
pause
exit /b %result%
