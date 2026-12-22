@echo off
setlocal EnableExtensions
if /i not "%SystemDrive%"=="X:" exit /b 2
if /i not "%SystemRoot%"=="X:\Windows" exit /b 2
wpeinit
set "D="
for %%v in (C D E F G H I J K L M N O P Q R S T U V W Y Z) do if exist %%v:\MOCHACI.TAG if exist %%v:\ALT.BCD if exist %%v:\DEV.CER set "D=%%v:"
if not defined D goto :off
cd /d "%D%\"
ver > PEINFO.TXT
echo SystemDrive=%SystemDrive% SystemRoot=%SystemRoot% >> PEINFO.TXT
set "DST=%SystemRoot%\System32\drivers\mochasd3.sys"
set "FIND=%SystemRoot%\System32\find.exe"
call :measure > NATIVE.TXT 2>&1
set "RC=%ERRORLEVEL%"
>PROBERC.TXT echo %RC%
if "%RC%"=="0" call :option >> NATIVE.TXT 2>&1
echo PROBE-FINISHED>DONE.TXT
:off
wpeutil shutdown
exit /b

:measure
echo volume=%D% system=%SystemRoot%
"%D%\PROBE.EXE" > BEFORE.TXT
set "R=%ERRORLEVEL%"
echo BEGIN_BEFORE
type BEFORE.TXT
echo END_BEFORE
echo PRE_OBS_RC=%R%
if not "%R%"=="0" exit /b 3
"%FIND%" /i "ci class=103 ntstatus=0x00000000 flags=0x00000301" BEFORE.TXT >nul
if not errorlevel 1 goto :ci_ok
"%FIND%" /i "ci class=103 ntstatus=0x00000000 flags=0x00000303" BEFORE.TXT >nul
if errorlevel 1 exit /b 4
:ci_ok
"%D%\sc.exe" query mochasd3
set "R=%ERRORLEVEL%"
echo SC_PRE_RC=%R%
if not "%R%"=="1060" exit /b 5
set "P=0"
if exist "%DST%" set "P=1"
echo DEST_PREEXIST=%P%
if not "%P%"=="0" exit /b 6
"%D%\certutil.exe" -addstore Root "%D%\DEV.CER"
set "R=%ERRORLEVEL%"
echo ROOT_RC=%R%
if not "%R%"=="0" exit /b 7
rem Minimal WinPE has no initial publisher store; create it only inside the X: session.
"%D%\certutil.exe" -f -addstore TrustedPublisher "%D%\DEV.CER"
set "R=%ERRORLEVEL%"
echo PUBLISHER_RC=%R%
if not "%R%"=="0" exit /b 8
"%D%\certutil.exe" -store Root @THUMB@
set "R=%ERRORLEVEL%"
echo ROOT_LOOKUP_RC=%R%
if not "%R%"=="0" exit /b 9
"%D%\certutil.exe" -store TrustedPublisher @THUMB@
set "R=%ERRORLEVEL%"
echo PUBLISHER_LOOKUP_RC=%R%
if not "%R%"=="0" exit /b 10
copy /b "%D%\MOCHASD3.SYS" "%DST%"
set "R=%ERRORLEVEL%"
echo COPY_RC=%R%
if not "%R%"=="0" exit /b 11
"%D%\certutil.exe" -hashfile "%DST%" SHA256 > HASH.TXT 2>&1
set "R=%ERRORLEVEL%"
echo BEGIN_HASH
type HASH.TXT
echo END_HASH
echo HASH_RC=%R%
if not "%R%"=="0" exit /b 12
"%FIND%" /i "@SYS_SHA@" HASH.TXT >nul
if not errorlevel 1 goto :hash_ok
"%FIND%" /i "@SYS_SPACED@" HASH.TXT >nul
if errorlevel 1 exit /b 13
:hash_ok
echo BEGIN_WITNESS
"%D%\WITNESS.EXE" SDBUS.SYS SDORIG.CAT MOCHASD3.CAT "%DST%"
set "R=%ERRORLEVEL%"
echo END_WITNESS
echo WITNESS_RC=%R%
if not "%R%"=="0" exit /b 14
"%D%\sc.exe" create mochasd3 type= kernel start= demand error= normal group= "System Bus Extender" binPath= \SystemRoot\System32\drivers\mochasd3.sys
set "R=%ERRORLEVEL%"
echo SC_CREATE_RC=%R%
if not "%R%"=="0" exit /b 15
set "K=HKLM\SYSTEM\CurrentControlSet\Services\mochasd3"
"%SystemRoot%\System32\reg.exe" add "%K%" /v BootFlags /t REG_DWORD /d 8 /f
if errorlevel 1 exit /b 17
"%SystemRoot%\System32\reg.exe" add "%K%\Parameters" /v SdCmdFlags /t REG_BINARY /d @SD_FLAGS@ /f
if errorlevel 1 exit /b 18
"%SystemRoot%\System32\reg.exe" add "%K%\Parameters" /v SdAppCmdFlags /t REG_BINARY /d @APP_FLAGS@ /f
if errorlevel 1 exit /b 19
"%SystemRoot%\System32\reg.exe" query "%K%" /s
if errorlevel 1 exit /b 20
echo SERVICE_PARAMS_RC=0
"%D%\sc.exe" qc mochasd3
"%D%\sc.exe" start mochasd3
set "R=%ERRORLEVEL%"
echo SC_START_RC=%R%
"%D%\PROBE.EXE" > AFTER.TXT
set "R=%ERRORLEVEL%"
echo BEGIN_AFTER
type AFTER.TXT
echo END_AFTER
echo POST_OBS_RC=%R%
"%D%\sc.exe" query mochasd3
set "Q=%ERRORLEVEL%"
echo SC_QUERY_RC=%Q%
if not "%R%"=="0" exit /b 16
exit /b 0

:option
rem Only an alternate copy on this scratch FAT, never the active or a physical BCD.
"%SystemRoot%\System32\bcdedit.exe" /store "%D%\ALT.BCD" /set {default} testsigning on
set "R=%ERRORLEVEL%"
echo BCD_REQUEST_RC=%R%
"%SystemRoot%\System32\bcdedit.exe" /store "%D%\ALT.BCD" /enum {default}
exit /b %R%
