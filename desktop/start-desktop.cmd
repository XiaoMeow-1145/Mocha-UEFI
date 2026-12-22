@echo off
setlocal
set "MOCHA_LOG=%TEMP%\mocha-desktop-launch.log"
>>"%MOCHA_LOG%" echo MOCHA_LAUNCH_BEGIN %DATE% %TIME%
wpeinit >>"%MOCHA_LOG%" 2>&1
>>"%MOCHA_LOG%" echo WPEINIT_RETURNED ERRORLEVEL=%ERRORLEVEL%
"%SystemRoot%\System32\MochaProbe.exe" >>"%MOCHA_LOG%" 2>&1
>>"%MOCHA_LOG%" echo MOCHA_PROBE_RETURNED ERRORLEVEL=%ERRORLEVEL%
if exist "%SystemRoot%\System32\MochaTouch.exe" start "Mocha touch input" /b "%SystemRoot%\System32\MochaTouch.exe" >>"%MOCHA_LOG%" 2>&1
>>"%MOCHA_LOG%" echo MOCHA_DESKTOP_STARTING
start "Mocha PE desktop" /wait "%SystemRoot%\System32\MochaDesktop.exe"
>>"%MOCHA_LOG%" echo MOCHA_DESKTOP_RETURNED ERRORLEVEL=%ERRORLEVEL%
"%SystemRoot%\System32\MochaProbe.exe" --show-console >>"%MOCHA_LOG%" 2>&1
endlocal
