@echo off
rem Builds the Windows version with the compiler that is part of every Windows. Nothing has to be installed.
rem   build.cmd        flash.exe (the release calls it by its Chinese name)
rem   build.cmd test   test.exe, which writes to a virtual disk only (tests\windows.ps1)
setlocal
cd /d "%~dp0"
set NET=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319
set REF=/r:"%NET%\WPF\PresentationFramework.dll" /r:"%NET%\WPF\PresentationCore.dll" /r:"%NET%\WPF\WindowsBase.dll" /r:"%NET%\System.Xaml.dll" /r:"%NET%\System.Web.Extensions.dll" /r:"%NET%\System.IO.Compression.dll" /r:"%NET%\System.IO.Compression.FileSystem.dll"
set ALL=/nologo /utf8output /codepage:65001 /optimize+ /warnaserror+ /platform:x64 %REF% /resource:style.xaml,style.xaml /resource:..\app\words.json,words.json /win32manifest:app.manifest
if "%1"=="test" (
  "%NET%\csc.exe" %ALL% /target:exe /define:TEST /out:test.exe Flash.cs Image.cs Make.cs Window.cs Test.cs
) else (
  "%NET%\csc.exe" %ALL% /target:winexe /out:flash.exe Flash.cs Image.cs Make.cs Window.cs
)
exit /b %errorlevel%
