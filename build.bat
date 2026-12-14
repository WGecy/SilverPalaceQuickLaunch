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
rem -municode : wmain, so Chinese paths arrive as UTF-16 without codepage loss
rem -mwindows : GUI subsystem, a double-click never flashes an extra console
"%GCC%" -O2 -Wall -Wextra -municode -mwindows -o SilverPalaceQuickLaunch.exe src\dlauncher.c -lbcrypt
if errorlevel 1 (
    echo [ERROR] build failed.
    pause
    exit /b 1
)

echo Done: SilverPalaceQuickLaunch.exe
pause