@echo off
rem Stops the exam lock for this user (it notices within a second).
if not exist "%LOCALAPPDATA%\ExamLock" mkdir "%LOCALAPPDATA%\ExamLock"
type nul > "%LOCALAPPDATA%\ExamLock\stop"
echo.
echo    Exam mode is OFF.
echo.
timeout /t 3 >nul
