@echo off
setlocal
rem Installs HashCheck (Rust) for the current user. No administrator rights needed.

set "SRC=%~dp0hashcheck.dll"
set "DEST=%LOCALAPPDATA%\Programs\HashCheck"

if not exist "%SRC%" (
    echo hashcheck.dll was not found next to this script.
    goto :fail
)

if not exist "%DEST%" mkdir "%DEST%" || goto :fail

rem Remove the previous version. Explorer may still have it loaded, which
rem prevents deleting it, but it can still be moved to the temp folder.
if exist "%DEST%\hashcheck.dll" (
    regsvr32 /u /s "%DEST%\hashcheck.dll"
    move /y "%DEST%\hashcheck.dll" "%TEMP%\hashcheck-old-%RANDOM%%RANDOM%.dll" >nul || goto :fail
)

copy /y "%SRC%" "%DEST%\hashcheck.dll" >nul || goto :fail
copy /y "%~dp0uninstall.cmd" "%DEST%\uninstall.cmd" >nul

regsvr32 /s "%DEST%\hashcheck.dll"
if errorlevel 1 (
    echo Registering the DLL failed.
    goto :fail
)

echo HashCheck was installed to %DEST%
echo Open a file's Properties in Explorer to see the Checksums tab.
pause
exit /b 0

:fail
echo Installation failed.
pause
exit /b 1
