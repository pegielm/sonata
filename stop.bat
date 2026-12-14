@echo off
REM Stop sonata: the instance recorded in data\sonata.pid by start.bat (its whole process tree, so the
REM Vite dev server goes too), then - as a fallback for instances started another way (`sonata`, an
REM IDE, ...) - whatever still listens on the backend port / Vite's :5173.
REM
REM   stop.bat [PORT]     PORT defaults to the one recorded in the pid file, else 8000
setlocal EnableExtensions

set "ROOT=%~dp0"
set "PIDFILE=%ROOT%data\sonata.pid"
set "PORT=%~1"
set "SONATA_PID="
set "FILE_PORT="
set "MODE="
set "STOPPED=0"

if exist "%PIDFILE%" for /f "usebackq tokens=1,2,3" %%a in ("%PIDFILE%") do set "SONATA_PID=%%a" & set "FILE_PORT=%%b" & set "MODE=%%c"
if not defined PORT set "PORT=%FILE_PORT%"
if not defined PORT set "PORT=8000"
echo %PORT%| findstr /r "^[0-9][0-9]*$" >nul 2>&1 || goto bad_port

if not defined SONATA_PID goto by_port
call :is_ours || goto stale
echo Stopping sonata (pid %SONATA_PID%) ...
taskkill /PID %SONATA_PID% /T /F >nul 2>&1 && set "STOPPED=1"
:stale
del /q "%PIDFILE%" >nul 2>&1

:by_port
call :kill_port %PORT% backend
REM Vite: only ours to stop if we started it (dev mode) or nothing told us otherwise (no pid file).
if /i not "%MODE%"=="serve" call :kill_port 5173 frontend

if "%STOPPED%"=="1" (echo Stopped.) else (echo sonata is not running.)
endlocal & exit /b 0

REM ---- helpers --------------------------------------------------------------------------------------
:is_ours
REM errorlevel 0 only if %SONATA_PID% is alive AND its command line mentions sonata (guards against a
REM recycled PID that now belongs to something else).
powershell -NoProfile -ExecutionPolicy Bypass -Command "$p = Get-CimInstance Win32_Process -Filter ('ProcessId=' + [int]$env:SONATA_PID) -ErrorAction SilentlyContinue; if ($p -and $p.CommandLine -like '*sonata*') { exit 0 } else { exit 1 }" >nul 2>&1
exit /b %ERRORLEVEL%

:kill_port
REM %1 = port, %2 = label. Kills every process LISTENING on that TCP port (netstat's last column is the PID).
for /f "tokens=5" %%p in ('netstat -ano ^| findstr /r /c:":%1 .*LISTENING"') do call :kill_pid %%p %1 %2
exit /b 0

:kill_pid
if "%1"=="0" exit /b 0
echo Stopping %3 on :%2 (pid %1) ...
taskkill /PID %1 /T /F >nul 2>&1 && set "STOPPED=1"
exit /b 0

:bad_port
echo [!] invalid port: %PORT%
endlocal & exit /b 64
