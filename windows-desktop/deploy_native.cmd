@echo off
setlocal EnableExtensions DisableDelayedExpansion
rem In the recovery environment assign letters to this guest's Windows and ESP
rem partitions first. Usage example with letters W and S: deploy.cmd W S zh-CN
if "%~1"=="" goto usage
if "%~2"=="" goto usage
for %%L in (A B C D E F G H I J K L M N O P Q R S T U V W X Y Z) do (
  if /i "%~1"=="%%L" set "WD=%%L:"
  if /i "%~2"=="%%L" set "SD=%%L:"
)
if not defined WD goto usage
if not defined SD goto usage
if /i "%WD%"=="%SD%" goto usage
if not exist "%WD%\Windows\explorer.exe" goto usage
if not exist "%WD%\Windows\System32\config\BCD-Template" goto usage
if not exist "%WD%\rtdeploy.id" goto usage
if not exist "%SD%\rtdeploy.id" goto usage
fc /b "%WD%\rtdeploy.id" "%SD%\rtdeploy.id" >nul || goto usage
set "BOOT=%SD%\EFI\Microsoft\Boot"
set "STORE=%BOOT%\BCD"
set "LOG=%SD%\bcdboot.log"
set "LANGOPT="
if not "%~3"=="" set "LANGOPT=/l %~3"
if exist "%BOOT%\BCD.before-native" (
  echo Previous native deployment backup exists. Inspect it before retrying.
  exit /b 3
)
if exist "%STORE%" move "%STORE%" "%BOOT%\BCD.before-native" >nul || goto failed
"%SystemRoot%\System32\bcdboot.exe" "%WD%\Windows" %LANGOPT% /s %SD% /f UEFI /v >"%LOG%" 2>&1 || goto failed
if not exist "%BOOT%\bootmgfw.efi" goto failed
if not exist "%SD%\EFI\Boot" md "%SD%\EFI\Boot" || goto failed
copy /b /y "%BOOT%\bootmgfw.efi" "%SD%\EFI\Boot\BOOTARM.EFI" >nul || goto failed
"%SystemRoot%\System32\bcdedit.exe" /store "%STORE%" /enum {bootmgr} >>"%LOG%" 2>&1 || goto failed
"%SystemRoot%\System32\bcdedit.exe" /store "%STORE%" /enum {default} >>"%LOG%" 2>&1 || goto failed
echo Microsoft BCDBoot finished. The boot manager and default OS loader are in %LOG%.
exit /b 0
:failed
if exist "%BOOT%\BCD.before-native" copy /b /y "%BOOT%\BCD.before-native" "%STORE%" >nul
echo Microsoft boot deployment failed. See %LOG%.
exit /b 1
:usage
echo Supply the matching RT system disk's Windows and EFI drive letters, then its locale.
echo Example: deploy.cmd W S zh-CN
exit /b 2
