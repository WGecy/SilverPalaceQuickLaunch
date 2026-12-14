@echo off
setlocal
rem ============================================================
rem  Silver Palace - start the game without the official launcher
rem ============================================================

rem --- edit this if your game is installed elsewhere ---
set "GAME=D:\Games\SilverPalaceGames\Silver Palace"

set "EXE=%~dp0SilverPalaceQuickLaunch.exe"

if not exist "%EXE%" (
    echo [ERROR] SilverPalaceQuickLaunch.exe not found.
    echo         Run build.bat first, or download a release build.
    pause
    exit /b 1
)

echo Starting Silver Palace ...
"%EXE%" "%GAME%"

echo.
echo Game exited.
pause