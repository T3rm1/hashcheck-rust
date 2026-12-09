@echo off
setlocal
rem Uninstalls HashCheck (Rust) for the current user.

set "DEST=%LOCALAPPDATA%\Programs\HashCheck"

rem A script can't delete the folder it runs from. When started from the
rem installation folder, run a copy from the temp folder instead.
if /i "%~dp0"=="%DEST%\" (
    copy /y "%~f0" "%TEMP%\hashcheck-uninstall.cmd" >nul
    cd /d "%TEMP%"
    "%TEMP%\hashcheck-uninstall.cmd"
    exit /b
)

rem The current folder can't be deleted either
cd /d "%TEMP%"

rem Explorer may still have the DLL loaded, which prevents deleting it, but it
rem can still be moved to the temp folder. Windows cleans that up later.
if exist "%DEST%\hashcheck.dll" (
    regsvr32 /u /s "%DEST%\hashcheck.dll"
    move /y "%DEST%\hashcheck.dll" "%TEMP%\hashcheck-old-%RANDOM%%RANDOM%.dll" >nul
)

rd /s /q "%DEST%" >nul 2>&1

if exist "%DEST%" (
    echo HashCheck was unregistered, but %DEST% could not be deleted.
    pause
    exit /b 1
)

echo HashCheck was uninstalled.
pause
