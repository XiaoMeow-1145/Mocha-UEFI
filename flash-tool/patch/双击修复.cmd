@echo off
chcp 65001 >nul
if not exist "%~dp0patch.ps1" goto part
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0patch.ps1"
exit /b %errorlevel%
:part
echo 请先把压缩包里的东西全部解压出来，再双击这个文件。
pause
