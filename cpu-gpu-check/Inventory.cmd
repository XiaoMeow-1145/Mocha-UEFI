@echo off
setlocal EnableExtensions DisableDelayedExpansion
set "base=Mocha-Inventory"
set "outdir=%~dp0"
:pick
set "log=%outdir%%base%-%RANDOM%-%RANDOM%.txt"
if exist "%log%" goto pick
(echo Mocha ARM32 build 15035 - Inventory) > "%log%" 2>nul
if not errorlevel 1 goto run
if /i "%outdir%"=="%TEMP%\" goto nowrite
set "outdir=%TEMP%\"
goto pick
:run
"%~dp0MochaCompute.exe" inventory >> "%log%" 2>&1
set "rc=%errorlevel%"
>> "%log%" echo launcher.exit=%rc%
start "" "%SystemRoot%\System32\notepad.exe" "%log%"
exit /b %rc%
:nowrite
echo Could not write a report. Extract this folder under Documents and try again.
pause
exit /b 5
