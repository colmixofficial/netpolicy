@echo off
rem ==========================================================================
rem  Start-ExamLock.cmd  -  starts the harmless exam lock for this user
rem
rem  Double-click it, or:  Start-ExamLock.cmd 90      (lock for 90 minutes)
rem  Needs no admin rights. Stops by itself after the time, at log off,
rem  or with Stop-ExamLock.cmd.
rem ==========================================================================

rem Exam length in minutes
set MINUTES=120
if not "%~1"=="" set MINUTES=%~1

rem Optional: a folder where every PC also writes its attempts log
rem (leave empty to keep the log only in %LOCALAPPDATA%\ExamLock)
set LOGDIR=

if "%LOGDIR%"=="" (
  start "" powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "%~dp0ExamLock.ps1" -Minutes %MINUTES%
) else (
  start "" powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "%~dp0ExamLock.ps1" -Minutes %MINUTES% -LogDir "%LOGDIR%"
)

echo.
echo    ==============================================
echo      EXAM MODE IS ON  (%MINUTES% minutes)
echo      Browsers are closed automatically.
echo      Good luck!
echo    ==============================================
echo.
timeout /t 8 >nul
