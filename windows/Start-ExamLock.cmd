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

rem Panel mode: connect to the exam lock control panel instead of a fixed time.
rem The teacher then switches the lock on and off in the browser. Leave SERVER
rem empty for the plain local mode (MINUTES above).
set SERVER=
set KEY=
set GROUP=

rem Optional: a folder where every PC also writes its attempts log
rem (leave empty to keep the log only in %LOCALAPPDATA%\ExamLock)
set LOGDIR=

set ARGS=-Minutes %MINUTES%
if not "%LOGDIR%"=="" set ARGS=%ARGS% -LogDir "%LOGDIR%"
if not "%SERVER%"=="" (
  if "%GROUP%"=="" set GROUP=Default
  set ARGS=%ARGS% -Server "%SERVER%" -Key "%KEY%" -Group "%GROUP%"
)
start "" powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "%~dp0ExamLock.ps1" %ARGS%

echo.
echo    ==============================================
if "%SERVER%"=="" (
  echo      EXAM MODE IS ON  ^(%MINUTES% minutes^)
) else (
  echo      CONNECTED TO THE PANEL  ^(group %GROUP%^)
)
echo      Browsers are closed automatically while the lock is on.
echo      Good luck!
echo    ==============================================
echo.
timeout /t 8 >nul
