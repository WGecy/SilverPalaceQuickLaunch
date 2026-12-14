@echo off
setlocal
rem Build SilverPalaceQuickLaunch.exe with MinGW-w64.
rem Adjust GCC if your toolchain lives somewhere else.

set "GCC=gcc"
where %GCC% >nul 2>nul
if errorlevel 1 (
    if exist "C:\Program Files\mingw64\bin\gcc.exe" (
        set "GCC=C:\Program Files\mingw64\bin\gcc.exe"
    ) else (
        echo [ERROR] gcc not found. Install MinGW-w64 or edit GCC in this file.
        pause
        exit /b 1
    )
)

echo Building SilverPalaceQuickLaunch.exe ...
"%GCC%" -O2 -Wall -o SilverPalaceQuickLaunch.exe src\dlauncher.c -lbcrypt
if errorlevel 1 (
    echo [ERROR] build failed.
    pause
    exit /b 1
)

echo Done: SilverPalaceQuickLaunch.exe
pause