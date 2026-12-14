@echo off
rem ============================================================
rem  Silver Palace - start the game without the official launcher
rem ============================================================
rem
rem  This is only a convenience wrapper. It does exactly what
rem  double-clicking SilverPalaceQuickLaunch.exe does:
rem  read SilverPalaceQuickLaunch.ini and start the game.
rem
rem  First run: the exe asks for the game path and saves it.
rem

if not exist "%~dp0SilverPalaceQuickLaunch.exe" (
    echo [ERROR] SilverPalaceQuickLaunch.exe not found.
    echo         Run build.bat first, or download a release build.
    pause
    exit /b 1
)

"%~dp0SilverPalaceQuickLaunch.exe"
if errorlevel 1 pause