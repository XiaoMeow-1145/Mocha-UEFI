@echo off
setlocal EnableExtensions DisableDelayedExpansion
if /i not "%SystemDrive%"=="X:" exit /b 2
if /i not "%SystemRoot%"=="X:\Windows" exit /b 2
"%SystemRoot%\System32\wpeinit.exe"
set "INIT_RC=%errorlevel%"
set "D="
set "AMBIGUOUS="
for %%v in (C D E F G H I J K L M N O P Q R S T U V W Y Z) do if exist %%v:\MOCHACI.TAG if exist %%v:\DEV.CER if exist %%v:\ALT.BCD (
    if defined D set "AMBIGUOUS=1"
    set "D=%%v:"
)
if not defined D goto :off
if defined AMBIGUOUS goto :off
cd /d "%D%\" || goto :off
>PEINFO.TXT ver
>>PEINFO.TXT echo SystemDrive=%SystemDrive% SystemRoot=%SystemRoot%
set "T=%SystemDrive%\SD3PNP"
set "INFROOT=%SystemRoot%\INF"
set "REPO=%SystemRoot%\System32\DriverStore\FileRepository"
set "FIND=%SystemRoot%\System32\find.exe"
call :measure >NATIVE.TXT 2>&1
set "RC=%errorlevel%"
>PROBERC.TXT echo %RC%
if "%RC%"=="0" call :option >>NATIVE.TXT 2>&1
>DONE.TXT echo PROBE-FINISHED
:off
"%SystemRoot%\System32\wpeutil.exe" shutdown
exit /b

:measure
set "BAD=0"
set "READY=1"
echo volume=%D% system=%SystemRoot%
echo WPEINIT_RC=%INIT_RC%
if not "%INIT_RC%"=="0" set "READY=0"
if not exist "%T%\" md "%T%"
if not exist "%T%\" set "READY=0"
for %%f in (MOCHASD3.INF MOCHASD3.CAT MOCHASD3.SYS SDBUS.SYS SDORIG.CAT) do if not exist "%D%\%%f" (
    echo missing_input=%D%\%%f
    set "READY=0"
)
call :hash "%D%\MOCHASD3.INF"
set "INPUT_HASH=%DIGEST%"
echo INPUT_INF_SHA256=%INPUT_HASH%
if "%INPUT_HASH%"=="NA" set "READY=0"
call :snapshot PRE BEFORE
call :scan PRE
set "ABSENT=NA"
if "%SCAN_RC%"=="0" set "ABSENT=0"
if "%SCAN_RC%,%OEM_MATCH%,%STORE_COUNT%,%NAMED_INF%"=="0,0,0,0" set "ABSENT=1"
echo PRE_PACKAGE_ABSENT=%ABSENT%
if not "%ABSENT%"=="1" set "READY=0"
call :trust

echo BEGIN_WITNESS
"%D%\WITNESS.EXE" SDBUS.SYS SDORIG.CAT MOCHASD3.CAT MOCHASD3.SYS
set "R=%errorlevel%"
echo END_WITNESS
echo WITNESS_RC=%R%
if not "%R%"=="0" set "READY=0"
call :logs PRE 0

echo DRVLOAD_PATH=%SystemRoot%\System32\drvload.exe
echo DRVLOAD_INPUT=%D%\MOCHASD3.INF
echo DRVLOAD_ATTEMPTED=%READY%
set "LOAD_RC=NA"
echo BEGIN_DRVLOAD
if "%READY%"=="1" call :drvload
echo END_DRVLOAD
echo DRVLOAD_RC=%LOAD_RC%
if "%READY%"=="0" set "BAD=1"
call :snapshot POST AFTER
call :logs POST 1
call :scan POST
exit /b %BAD%

:drvload
"%SystemRoot%\System32\drvload.exe" "%D%\MOCHASD3.INF"
set "LOAD_RC=%errorlevel%"
exit /b 0

:snapshot
echo BEGIN_%~2
"%D%\PROBE.EXE" >"%T%\OBS.TXT" 2>&1
set "R=%errorlevel%"
type "%T%\OBS.TXT"
echo END_%~2
echo %~1_OBS_RC=%R%
if not "%R%"=="0" set "BAD=1"
if "%~1"=="PRE" if not "%R%"=="0" set "READY=0"
if "%~1"=="PRE" call :baseline

echo BEGIN_INVENT_%~2
"%D%\INVENT.EXE"
set "R=%errorlevel%"
echo END_INVENT_%~2
echo %~1_INVENT_RC=%R%
if not "%R%"=="0" set "BAD=1"
if "%~1"=="PRE" if not "%R%"=="0" set "READY=0"

echo BEGIN_%~1_SERVICE
"%D%\sc.exe" query mochasd3
set "R=%errorlevel%"
echo END_%~1_SERVICE
echo %~1_SC_QUERY_RC=%R%
if "%~1"=="PRE" if not "%R%"=="1060" set "READY=0"
exit /b 0

:baseline
"%FIND%" /i "ci class=103 ntstatus=0x00000000 flags=0x00000301" <"%T%\OBS.TXT" >nul
if not errorlevel 1 goto :baseline_target
"%FIND%" /i "ci class=103 ntstatus=0x00000000 flags=0x00000303" <"%T%\OBS.TXT" >nul
if errorlevel 1 set "READY=0"
:baseline_target
"%FIND%" " target_matches=0 control_matches=1" <"%T%\OBS.TXT" >nul
if errorlevel 1 set "READY=0"
exit /b 0

:trust
"%D%\certutil.exe" -addstore Root "%D%\DEV.CER"
set "R=%errorlevel%"
echo ROOT_RC=%R%
if not "%R%"=="0" set "READY=0"
"%D%\certutil.exe" -f -addstore TrustedPublisher "%D%\DEV.CER"
set "R=%errorlevel%"
echo PUBLISHER_RC=%R%
if not "%R%"=="0" set "READY=0"
"%D%\certutil.exe" -store Root @THUMB@
set "R=%errorlevel%"
echo ROOT_LOOKUP_RC=%R%
if not "%R%"=="0" set "READY=0"
"%D%\certutil.exe" -store TrustedPublisher @THUMB@
set "R=%errorlevel%"
echo PUBLISHER_LOOKUP_RC=%R%
if not "%R%"=="0" set "READY=0"
exit /b 0

:scan
set "PH=%~1"
set "SCAN_RC=0"
set "OEM_TOTAL=0"
set "OEM_MATCH=0"
set "STORE_COUNT=0"
for %%e in (INF CAT SYS) do set "STORE_%%e_COUNT=0"
if not exist "%D%\%PH%\" md "%D%\%PH%"
if not exist "%D%\%PH%\" set "SCAN_RC=1"
rem Enumerate the complete parent directories, including hidden entries. A failing
rem wildcard lookup alone cannot distinguish an empty result from an unreadable path.
dir /a:-d /b /o:n "%INFROOT%" >"%T%\INFS.LST"
set "R=%errorlevel%"
echo %PH%_INF_DIR_RC=%R%
if not "%R%"=="0" set "SCAN_RC=1"
if "%R%"=="0" for /f "usebackq delims=" %%f in ("%T%\INFS.LST") do if /i "%%~xf"==".inf" call :oem "%%f"
dir /a:d /b /o:n "%REPO%" >"%T%\REPOS.LST"
set "R=%errorlevel%"
echo %PH%_REPO_DIR_RC=%R%
if not "%R%"=="0" set "SCAN_RC=1"
if "%R%"=="0" for /f "usebackq delims=" %%f in ("%T%\REPOS.LST") do call :store "%%f"
call :save "%INFROOT%\mochasd3.inf" "%PH%\NAMED.INF"
if errorlevel 1 set "SCAN_RC=1"
set "NAMED_INF=%PRESENT%"
echo named_inf phase=%PH% path="%INFROOT%\mochasd3.inf" file=%PH%\NAMED.INF present=%PRESENT% bytes=%BYTES% saved_bytes=%SAVED% copy_rc=%COPY_RC%
call :save "%SystemRoot%\System32\drivers\mochasd3.sys" "%PH%\LIVE.SYS"
if errorlevel 1 set "SCAN_RC=1"
echo live_sys phase=%PH% path="%SystemRoot%\System32\drivers\mochasd3.sys" file=%PH%\LIVE.SYS present=%PRESENT% bytes=%BYTES% saved_bytes=%SAVED% copy_rc=%COPY_RC%
if "%PH%"=="PRE" if "%PRESENT%"=="1" set "READY=0"
echo %PH%_OEM_TOTAL=%OEM_TOTAL%
echo %PH%_OEM_MATCH=%OEM_MATCH%
echo %PH%_STORE_COUNT=%STORE_COUNT%
echo %PH%_STORE_INF_COUNT=%STORE_INF_COUNT%
echo %PH%_STORE_CAT_COUNT=%STORE_CAT_COUNT%
echo %PH%_STORE_SYS_COUNT=%STORE_SYS_COUNT%
echo %PH%_SCAN_RC=%SCAN_RC%
if not "%SCAN_RC%"=="0" set "BAD=1"
exit /b 0

:oem
set "NAME=%~1"
if /i not "%NAME:~0,3%"=="oem" exit /b 0
set /a OEM_TOTAL+=1 >nul
set "FILE=%PH%\O%OEM_TOTAL%.INF"
call :save "%INFROOT%\%NAME%" "%FILE%"
set "R=%errorlevel%"
set "DIGEST=NA"
if "%R%,%PRESENT%"=="0,1" call :hash "%D%\%FILE%"
set "EXACT=NA"
if not "%DIGEST%"=="NA" if not "%INPUT_HASH%"=="NA" set "EXACT=0"
if "%EXACT%"=="0" if /i "%DIGEST%"=="%INPUT_HASH%" set "EXACT=1"
echo oem phase=%PH% index=%OEM_TOTAL% path="%INFROOT%\%NAME%" file=%FILE% bytes=%BYTES% saved_bytes=%SAVED% copy_rc=%COPY_RC% sha256=%DIGEST% exact=%EXACT%
if "%EXACT%"=="NA" set "SCAN_RC=1"
if not "%EXACT%"=="1" exit /b 0
set /a OEM_MATCH+=1 >nul
if "%PH%,%OEM_MATCH%"=="POST,1" call :alias "%FILE%" "PUB.INF" "%INFROOT%\%NAME%"
exit /b 0

:store
set "NAME=%~1"
if /i not "%NAME:~0,13%"=="mochasd3.inf_" exit /b 0
set /a STORE_COUNT+=1 >nul
set "STORE_DIR=%REPO%\%NAME%"
dir /a "%STORE_DIR%\." >nul
set "R=%errorlevel%"
echo store phase=%PH% index=%STORE_COUNT% path="%STORE_DIR%" dir_rc=%R%
if not "%R%"=="0" set "SCAN_RC=1"
for %%e in (INF CAT SYS) do call :store_file %%e
exit /b 0

:store_file
set "FILE=%PH%\S%STORE_COUNT%.%~1"
set "SRC=%STORE_DIR%\mochasd3.%~1"
call :save "%SRC%" "%FILE%"
set "R=%errorlevel%"
if not "%R%"=="0" set "SCAN_RC=1"
echo store_file phase=%PH% index=%STORE_COUNT% kind=%~1 path="%SRC%" file=%FILE% present=%PRESENT% bytes=%BYTES% saved_bytes=%SAVED% copy_rc=%COPY_RC%
if "%PRESENT%"=="0" exit /b 0
set /a STORE_%~1_COUNT+=1 >nul
if "%PH%,%STORE_COUNT%,%R%"=="POST,1,0" call :alias "%FILE%" "STORE.%~1" "%SRC%"
exit /b 0

:alias
call :save "%D%\%~1" "%~2"
if errorlevel 1 set "SCAN_RC=1"
if "%PRESENT%"=="0" set "SCAN_RC=1"
echo alias phase=%PH% path="%~3" from=%~1 file=%~2 bytes=%BYTES% saved_bytes=%SAVED% copy_rc=%COPY_RC%
exit /b 0

:logs
set "PH=%~1"
set "LOG_COUNT=0"
set "LOG_SAVED=0"
set "LOG_RC=0"
call :log DEV setupapi.dev.log DEV%~2.LOG
call :log OFF setupapi.offline.log OFF%~2.LOG
call :log APP setupapi.app.log APP%~2.LOG
echo %PH%_LOG_COUNT=%LOG_COUNT%
echo %PH%_LOG_SAVED=%LOG_SAVED%
echo %PH%_LOG_RC=%LOG_RC%
if not "%LOG_RC%"=="0" set "BAD=1"
exit /b 0

:log
call :save "%INFROOT%\%~2" "%~3"
set "R=%errorlevel%"
if not "%R%"=="0" set "LOG_RC=1"
echo log phase=%PH% kind=%~1 path="%INFROOT%\%~2" file=%~3 present=%PRESENT% bytes=%BYTES% saved_bytes=%SAVED% copy_rc=%COPY_RC%
if "%PH%,%~1,%PRESENT%"=="POST,DEV,0" set "LOG_RC=1"
if "%PRESENT%"=="0" exit /b 0
set /a LOG_COUNT+=1 >nul
if "%R%"=="0" set /a LOG_SAVED+=1 >nul
exit /b 0

:save
rem Binary copies preserve complete log encodings and package bytes on FAT.
rem Retry once if a live log changes length during the read.
set "PRESENT=0"
set "BYTES=NA"
set "SAVED=NA"
set "COPY_RC=NA"
if not exist "%~1" exit /b 0
set "PRESENT=1"
set "TRIES=0"
:copy_again
set /a TRIES+=1 >nul
set "BYTES=%~z1"
if not defined BYTES set "BYTES=NA"
copy /b /y "%~1" "%D%\%~2" >nul
set "COPY_RC=%errorlevel%"
set "SAVED=NA"
if not "%COPY_RC%"=="0" exit /b 1
if exist "%D%\%~2" for %%a in ("%D%\%~2") do set "SAVED=%%~za"
if not "%BYTES%"=="NA" if "%SAVED%"=="%BYTES%" if "%BYTES%"=="%~z1" exit /b 0
if "%TRIES%"=="1" goto :copy_again
exit /b 1

:hash
set "DIGEST=NA"
"%D%\certutil.exe" -hashfile "%~1" SHA256 >"%T%\HASH.TMP" 2>&1
set "HASH_TOOL_RC=%errorlevel%"
echo hashfile path="%~1" certutil_rc=%HASH_TOOL_RC%
if exist "%T%\HASH.TMP" type "%T%\HASH.TMP"
if not "%HASH_TOOL_RC%"=="0" exit /b 1
rem Accept one full SHA-256 line, with or without the older byte separators.
set "HASH_COUNT=0"
for /f "usebackq delims=" %%h in ("%T%\HASH.TMP") do (
    set "HASH_LINE=%%h"
    call :hash_line
)
if "%HASH_COUNT%"=="1" exit /b 0
set "DIGEST=NA"
exit /b 1

:hash_line
set "LINE=%HASH_LINE: =%"
if "%LINE:~63,1%"=="" exit /b 0
if not "%LINE:~64,1%"=="" exit /b 0
rem A remaining non-hex token disqualifies this line, including the FOR /F EOL marker.
if not "%LINE:|=%"=="%LINE%" exit /b 0
for /f "eol=| delims=0123456789abcdefABCDEF" %%x in ("%LINE%") do if not "%%x"=="" exit /b 0
set /a HASH_COUNT+=1 >nul
set "DIGEST=%LINE%"
exit /b 0

:option
rem The host stages a separate copy of the known original loader store at FAT root.
call :hash "%D%\ALT.BCD"
echo BCD_INPUT_SHA256=%DIGEST%
if /i not "%DIGEST%"=="8d847b9ae15582b14f307571d9509ad923127e02534f95b9ffcb6b21326e35b7" (
    echo BCD_REQUEST_RC=NA
    exit /b 1
)
"%SystemRoot%\System32\bcdedit.exe" /store "%D%\ALT.BCD" /set {default} testsigning on
set "R=%errorlevel%"
echo BCD_REQUEST_RC=%R%
"%SystemRoot%\System32\bcdedit.exe" /store "%D%\ALT.BCD" /enum {default}
exit /b %R%
