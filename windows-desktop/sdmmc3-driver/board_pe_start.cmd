@echo off
setlocal EnableExtensions DisableDelayedExpansion
echo BOOT=MOCHA-BOARD-PE/1
rem Started by the stock winpeshl cmd /d /k. All paths below are in the PE.
set "BOARD_PROTOCOL=1"
set "CERT_NOT_BEFORE=@NOT_BEFORE@"
set "CERT_NOT_AFTER=@NOT_AFTER@"
set "BIN=X:\Windows\System32"
set "PKG=X:\Mocha"
set "LOG=X:\MochaLog"
set "FIND=X:\Windows\System32\find.exe"
set "ERRORLEVEL="
set "HAVE_LOG=0"
set "DRVLOAD_ATTEMPTED=0"
set "BOARD_RC=2"
for %%v in (WPEINIT_RC PRE_OS POST_OS PRE_CI POST_CI PRE_OBS_RC POST_OBS_RC PRE_INVENT_RC POST_INVENT_RC PRE_TREE_RC POST_TREE_RC PRE_LOG_RC POST_LOG_RC CERT_OK THUMB_OK INF_SHA_OK CAT_SHA_OK SYS_SHA_OK ROOT_RC PUBLISHER_RC ROOT_LOOKUP_RC PUBLISHER_LOOKUP_RC DRVLOAD_RC) do set "%%v=NA"
for %%p in (PRE POST) do (
    set "CLOCK_%%p_AVAILABLE=0"
    set "CLOCK_%%p_UTC=NA"
    set "CLOCK_%%p_RC=NA"
    set "%%p_TARGET_STATE=UNKNOWN"
    set "%%p_TARGET_COUNT=NA"
    set "%%p_CONTROL_COUNT=NA"
)

set "GATE_REASON=not_x_winpe"
if /i not "%SystemDrive%"=="X:" goto :unavailable
if /i not "%SystemRoot%"=="X:\Windows" goto :unavailable
rem This key and Version are already present in the pristine Setup WIM hive.
"%BIN%\reg.exe" query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\WinPE" /v Version >nul 2>&1
if not "%errorlevel%"=="0" goto :unavailable
cd /d "%BIN%" || goto :unavailable
set "PATH=%BIN%;X:\Windows;%PKG%"
set "GATE_REASON=ram_log_unavailable"
if not exist "%LOG%\" md "%LOG%"
if not exist "%LOG%\" goto :unavailable
rem Claim this boot's snapshots once. A second call preserves the first attempt.
md "%LOG%\PRE" >nul 2>&1
if errorlevel 1 goto :prior_run
md "%LOG%\POST" || goto :unavailable
set "HAVE_LOG=1"
set "TEMP=%LOG%"
set "TMP=%LOG%"
>"%LOG%\SIZES.TXT" echo BOOT=MOCHA-BOARD-PE/1
for %%f in (DEV.CER MOCHASD3.INF MOCHASD3.CAT MOCHASD3.SYS OBS.EXE INVENT.EXE TREE.EXE CLOCK.EXE certutil.exe) do call :size INPUT "%PKG%\%%f"

"%BIN%\wpeinit.exe" >"%LOG%\WPEINIT.TXT" 2>&1
set "WPEINIT_RC=%errorlevel%"
call :clock PRE
call :snapshot PRE 0
call :setup_logs PRE
call :pin DEV.CER SHA256 @CERT_SHA@ CERT_OK
call :pin DEV.CER SHA1 @THUMB@ THUMB_OK
call :pin MOCHASD3.INF SHA256 @INF_SHA@ INF_SHA_OK
call :pin MOCHASD3.CAT SHA256 @CAT_SHA@ CAT_SHA_OK
call :pin MOCHASD3.SYS SHA256 @SYS_SHA@ SYS_SHA_OK

set "GATE_REASON=wpeinit"
if not "%WPEINIT_RC%"=="0" goto :after_load
set "GATE_REASON=observer"
if not "%PRE_OBS_RC%"=="0" goto :after_load
set "GATE_REASON=os_version"
if not "%PRE_OS%"=="10.0.15035" goto :after_load
set "GATE_REASON=ci_policy"
if not "%PRE_CI%"=="0x00000303" goto :after_load
set "GATE_REASON=cert_identity"
if not "%CERT_OK%,%THUMB_OK%"=="1,1" goto :after_load
set "GATE_REASON=package_hash"
if not "%INF_SHA_OK%,%CAT_SHA_OK%,%SYS_SHA_OK%"=="1,1,1" goto :after_load
set "GATE_REASON=missing_drvload"
if not exist "%BIN%\drvload.exe" goto :after_load

set "GATE_REASON=root_store"
"%PKG%\certutil.exe" -addstore Root "%PKG%\DEV.CER" >"%LOG%\ROOT-ADD.TXT" 2>&1
set "ROOT_RC=%errorlevel%"
if not "%ROOT_RC%"=="0" goto :after_load
set "GATE_REASON=publisher_store"
"%PKG%\certutil.exe" -f -addstore TrustedPublisher "%PKG%\DEV.CER" >"%LOG%\PUB-ADD.TXT" 2>&1
set "PUBLISHER_RC=%errorlevel%"
if not "%PUBLISHER_RC%"=="0" goto :after_load
set "GATE_REASON=root_lookup"
"%PKG%\certutil.exe" -store Root @THUMB@ >"%LOG%\ROOT-GET.TXT" 2>&1
set "ROOT_LOOKUP_RC=%errorlevel%"
if not "%ROOT_LOOKUP_RC%"=="0" goto :after_load
set "GATE_REASON=publisher_lookup"
"%PKG%\certutil.exe" -store TrustedPublisher @THUMB@ >"%LOG%\PUB-GET.TXT" 2>&1
set "PUBLISHER_LOOKUP_RC=%errorlevel%"
if not "%PUBLISHER_LOOKUP_RC%"=="0" goto :after_load

set "GATE_REASON=pass"
set "DRVLOAD_ATTEMPTED=1"
"X:\Windows\System32\drvload.exe" "X:\Mocha\MOCHASD3.INF" >"%LOG%\DRVLOAD.TXT" 2>&1
set "DRVLOAD_RC=%errorlevel%"
set "BOARD_RC=3"
if "%DRVLOAD_RC%"=="0" set "BOARD_RC=0"

:after_load
if "%DRVLOAD_ATTEMPTED%"=="0" type nul >"%LOG%\DRVLOAD.TXT"
call :snapshot POST 1
call :setup_logs POST
call :clock POST
call :photo >"%LOG%\PHOTO.TXT"
for %%f in ("%LOG%\*.TXT") do if /i not "%%~nxf"=="SIZES.TXT" call :size OUTPUT "%%~ff"
call :receipt >"%LOG%\RESULT.NEW"
ren "%LOG%\RESULT.NEW" RESULT.TXT || goto :receipt_error
call :photo
exit /b %BOARD_RC%

:prior_run
set "GATE_REASON=prior_or_incomplete_run"
if not exist "%LOG%\RESULT.TXT" goto :unavailable
if not exist "%LOG%\PHOTO.TXT" goto :unavailable
echo Showing the first attempt from this boot.
type "%LOG%\PHOTO.TXT"
exit /b 2

:receipt_error
set "BOARD_RC=4"
echo Failed to publish %LOG%\RESULT.TXT.
:unavailable
call :photo
exit /b %BOARD_RC%

:clock
rem Record PE wall time for comparison with the certificate validity interval.
"%PKG%\CLOCK.EXE" >"%LOG%\CLOCK-%~1.TXT" 2>"%LOG%\CLOCK-%~1-ERR.TXT"
set "CLOCK_%~1_RC=%errorlevel%"
setlocal EnableDelayedExpansion
if not "!CLOCK_%~1_RC!"=="0" exit /b 0
set "CLOCK_LINE="
for /f %%n in ('%FIND% /v /c "" ^< "%LOG%\CLOCK-%~1.TXT"') do if "%%n"=="1" <"%LOG%\CLOCK-%~1.TXT" set /p "CLOCK_LINE="
if not defined CLOCK_LINE exit /b 0
set "SHAPE=!CLOCK_LINE!"
for %%d in (1 2 3 4 5 6 7 8 9) do set "SHAPE=!SHAPE:%%d=0!"
if not "!SHAPE!"=="CLOCK_UTC=0000-00-00T00:00:00.000Z" exit /b 0
endlocal & set "CLOCK_%~1_UTC=%CLOCK_LINE:~10%"
set "CLOCK_%~1_AVAILABLE=1"
exit /b 0

:pin
rem 15035 writes a contiguous digest on one line. FIND selects candidates.
rem Require precisely one whole line equal to the build-time pin, ignoring case.
set "%~4=0"
"%PKG%\certutil.exe" -hashfile "%PKG%\%~1" %~2 >"%LOG%\%~4.TXT" 2>&1
if not "%errorlevel%"=="0" exit /b 1
"%FIND%" /i "%~3" <"%LOG%\%~4.TXT" >"%LOG%\PIN.TMP"
if not "%errorlevel%"=="0" exit /b 1
set "PIN_LINE="
for /f "usebackq delims=" %%h in ("%LOG%\PIN.TMP") do (
    if defined PIN_LINE exit /b 1
    set "PIN_LINE=%%h"
)
if /i not "%PIN_LINE%"=="%~3" exit /b 1
set "%~4=1"
exit /b 0

:snapshot
"%PKG%\OBS.EXE" >"%LOG%\%~1-OBS.TXT" 2>&1
set "%~1_OBS_RC=%errorlevel%"
set "TARGET_COUNT=NA"
set "CONTROL_COUNT=NA"
for /f "usebackq tokens=1-7 delims== " %%a in ("%LOG%\%~1-OBS.TXT") do (
    if "%%a %%b %%c %%d"=="os ntstatus 0x00000000 version" set "%~1_OS=%%e"
    if "%%a %%b %%c %%d %%e %%f"=="ci class 103 ntstatus 0x00000000 flags" set "%~1_CI=%%g"
    if "%%a %%b %%d %%f"=="summary total target_matches control_matches" (
        set "TARGET_COUNT=%%e"
        set "CONTROL_COUNT=%%g"
    )
)
set "%~1_TARGET_COUNT=%TARGET_COUNT%"
set "%~1_CONTROL_COUNT=%CONTROL_COUNT%"
if "%CONTROL_COUNT%"=="1" if not "%TARGET_COUNT%"=="NA" (
    set "%~1_TARGET_STATE=MULTIPLE"
    if "%TARGET_COUNT%"=="0" set "%~1_TARGET_STATE=ABSENT"
    if "%TARGET_COUNT%"=="1" set "%~1_TARGET_STATE=PRESENT"
)
rem Save every original device row even when no USB control is present (RC 3).
"%PKG%\INVENT.EXE" >"%LOG%\%~1-INV.TXT" 2>&1
set "%~1_INVENT_RC=%errorlevel%"
"%PKG%\TREE.EXE" >"%LOG%\TREE%~2.TXT" 2>&1
set "%~1_TREE_RC=%errorlevel%"
call :size %~1 "%BIN%\drivers\mochasd3.sys"
exit /b 0

:setup_logs
set "SNAP_RC=0"
set "LOG_COUNT=0"
for %%s in ("X:\Windows\INF\setupapi*.log*") do if exist "%%~fs" call :copy_log %~1 "%%~fs" "%LOG%\%~1\%%~nxs"
if not exist "X:\Windows\INF\" set "SNAP_RC=1"
if "%~1"=="POST" if not exist "X:\Windows\INF\setupapi.dev.log" set "SNAP_RC=1"
>>"%LOG%\SIZES.TXT" echo phase=%~1 setupapi_files=%LOG_COUNT%
set "%~1_LOG_RC=%SNAP_RC%"
exit /b 0

:copy_log
set /a LOG_COUNT+=1 >nul
set "TRIES=0"
:copy_again
set /a TRIES+=1 >nul
set "SRC_BYTES=%~z2"
copy /b /y "%~2" "%~3" >nul
set "COPY_RC=%errorlevel%"
set "SAVED_BYTES=%~z3"
if not defined SAVED_BYTES set "SAVED_BYTES=NA"
>>"%LOG%\SIZES.TXT" echo phase=%~1 file="%~nx2" attempt=%TRIES% bytes=%SRC_BYTES% saved_bytes=%SAVED_BYTES% bytes_after=%~z2 copy_rc=%COPY_RC%
if "%COPY_RC%"=="0" if "%SAVED_BYTES%"=="%SRC_BYTES%" if "%SRC_BYTES%"=="%~z2" exit /b 0
if "%TRIES%"=="1" goto :copy_again
set "SNAP_RC=1"
exit /b 1

:size
set "FILE_BYTES=%~z2"
if not defined FILE_BYTES set "FILE_BYTES=NA"
>>"%LOG%\SIZES.TXT" echo phase=%~1 path="%~2" bytes=%FILE_BYTES%
exit /b 0

:receipt
setlocal EnableDelayedExpansion
for %%k in (BOARD_PROTOCOL GATE_REASON WPEINIT_RC CERT_NOT_BEFORE CERT_NOT_AFTER CLOCK_PRE_AVAILABLE CLOCK_PRE_UTC CLOCK_PRE_RC CLOCK_POST_AVAILABLE CLOCK_POST_UTC CLOCK_POST_RC PRE_OS POST_OS PRE_CI POST_CI PRE_OBS_RC POST_OBS_RC PRE_INVENT_RC POST_INVENT_RC PRE_TREE_RC POST_TREE_RC PRE_TARGET_STATE POST_TARGET_STATE PRE_TARGET_COUNT POST_TARGET_COUNT PRE_CONTROL_COUNT POST_CONTROL_COUNT CERT_OK THUMB_OK INF_SHA_OK CAT_SHA_OK SYS_SHA_OK ROOT_RC PUBLISHER_RC ROOT_LOOKUP_RC PUBLISHER_LOOKUP_RC DRVLOAD_ATTEMPTED DRVLOAD_RC PRE_LOG_RC POST_LOG_RC BOARD_RC) do echo %%k=!%%k!
exit /b 0

:photo
echo BOOT=MOCHA-BOARD-PE/1  gate=%GATE_REASON%  wpeinit=%WPEINIT_RC%
echo Pins cert/thumb=%CERT_OK%/%THUMB_OK% inf/cat/sys=%INF_SHA_OK%/%CAT_SHA_OK%/%SYS_SHA_OK%  stores=%ROOT_RC%/%PUBLISHER_RC%
call :photo_phase PRE 0 %PRE_INVENT_RC% %PRE_TREE_RC%
call :photo_phase POST 1 %POST_INVENT_RC% %POST_TREE_RC%
echo CERT_NOT_BEFORE=%CERT_NOT_BEFORE% CERT_NOT_AFTER=%CERT_NOT_AFTER%
echo CLOCK_PRE_UTC=%CLOCK_PRE_UTC% CLOCK_PRE_AVAILABLE=%CLOCK_PRE_AVAILABLE% CLOCK_PRE_RC=%CLOCK_PRE_RC%
echo CLOCK_POST_UTC=%CLOCK_POST_UTC% CLOCK_POST_AVAILABLE=%CLOCK_POST_AVAILABLE% CLOCK_POST_RC=%CLOCK_POST_RC%
echo Kernel modules       mochasd3.sys matches     ntoskrnl.exe matches     obs rc
echo   PRE   %PRE_TARGET_STATE%        %PRE_TARGET_COUNT%                     %PRE_CONTROL_COUNT%                  %PRE_OBS_RC%
echo   POST  %POST_TARGET_STATE%        %POST_TARGET_COUNT%                     %POST_CONTROL_COUNT%                  %POST_OBS_RC%
echo CI pre=%PRE_CI% post=%POST_CI%  drvload attempted=%DRVLOAD_ATTEMPTED% rc=%DRVLOAD_RC%
echo BOARD_RC=%BOARD_RC%  SetupAPI copy rc pre/post=%PRE_LOG_RC%/%POST_LOG_RC%
if "%HAVE_LOG%"=="1" echo Logs and byte counts in %LOG%
exit /b 0

:photo_phase
echo %~1 inventory rc=%~3 tree rc=%~4
if not "%HAVE_LOG%"=="1" (
    echo Inventory and tree unavailable.
    exit /b 0
)
"%FIND%" "summary total=" <"%LOG%\%~1-INV.TXT" || echo Inventory summary unavailable.
"%FIND%" "target index=" <"%LOG%\%~1-INV.TXT"
"%FIND%" "module role=target " <"%LOG%\%~1-OBS.TXT"
"%FIND%" "board_summary" <"%LOG%\TREE%~2.TXT" || echo Tree summary unavailable.
"%FIND%" "board_target" <"%LOG%\TREE%~2.TXT"
"%FIND%" "board_child" <"%LOG%\TREE%~2.TXT"
exit /b 0
