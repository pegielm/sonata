@echo off
REM Start sonata in its own console window (stop it with stop.bat, or Ctrl-C / close that window).
REM
REM   start.bat [PORT]            single process: API + the built UI on one port (default 8000)
REM   start.bat --dev [PORT]      development: backend on PORT + Vite dev server (hot reload) on :5173
REM   start.bat --host 0.0.0.0    bind wider than loopback (set SONATA_TOKEN first - see README, Security model)
REM   start.bat --open            also open the UI in your browser
REM
REM Without --dev, a missing frontend\dist means API only; run install.bat to get the UI.
REM Run install.bat once first.
setlocal EnableExtensions

set "ROOT=%~dp0"
set "PORT=8000"
set "DEV=0"
set "MODE=serve"
set "EXTRA="
set "RC=0"

REM Pause before exiting on an error only when double-clicked from Explorer.
set "INTERACTIVE=0"
echo %CMDCMDLINE% | findstr /i /c:"%~nx0" >nul 2>&1 && set "INTERACTIVE=1"
if defined CI set "INTERACTIVE=0"
if "%INTERACTIVE%"=="1" powershell -NoProfile -Command "if ([Console]::IsInputRedirected) { exit 1 }" >nul 2>&1 || set "INTERACTIVE=0"

:parse
if "%~1"=="" goto parsed
if /i "%~1"=="--dev" set "DEV=1" & set "MODE=dev" & shift & goto parse
if /i "%~1"=="--open" set "EXTRA=%EXTRA% --open" & shift & goto parse
if /i "%~1"=="--port" set "PORT=%~2" & shift & shift & goto parse
if /i "%~1"=="--host" set "EXTRA=%EXTRA% --host %~2" & shift & shift & goto parse
if /i "%~1"=="--help" goto usage
if /i "%~1"=="-h" goto usage
set "PORT=%~1"
shift
goto parse
:parsed
echo %PORT%| findstr /r "^[0-9][0-9]*$" >nul 2>&1 || goto bad_port

set "SONATA_EXE=%ROOT%backend\.venv\Scripts\sonata.exe"
if not exist "%SONATA_EXE%" goto not_installed

REM One instance per checkout: the pid file ("PID PORT MODE") is how stop.bat finds it.
set "PIDFILE=%ROOT%data\sonata.pid"
if not exist "%ROOT%data" mkdir "%ROOT%data"
set "SONATA_PID="
if exist "%PIDFILE%" for /f "usebackq tokens=1" %%a in ("%PIDFILE%") do set "SONATA_PID=%%a"
if defined SONATA_PID call :is_ours && goto already_running
if exist "%PIDFILE%" del /q "%PIDFILE%" >nul 2>&1

set "SONATA_ARGS=--port %PORT%%EXTRA%"
if "%DEV%"=="1" set "SONATA_ARGS=%SONATA_ARGS% --frontend"
set "SONATA_RUN="%SONATA_EXE%" %SONATA_ARGS%"

REM Launch `cmd /k "<sonata.exe> <args>"` in a new window and capture that window's PID. /k keeps the
REM window open if sonata exits, so a startup error stays readable. Paths travel via the environment, so
REM spaces in the checkout path need no extra quoting here.
set "SONATA_PID="
for /f "usebackq delims=" %%p in (`powershell -NoProfile -ExecutionPolicy Bypass -Command "(Start-Process -FilePath $env:COMSPEC -ArgumentList ('/k ' + [char]34 + $env:SONATA_RUN + [char]34) -WorkingDirectory $env:ROOT -PassThru).Id"`) do set "SONATA_PID=%%p"
if not defined SONATA_PID goto launch_failed
>"%PIDFILE%" echo %SONATA_PID% %PORT% %MODE%

echo sonata started in a new window (pid %SONATA_PID%).
if "%DEV%"=="1" goto msg_dev
if exist "%ROOT%frontend\dist\index.html" goto msg_ui
echo   http://127.0.0.1:%PORT%   API only - no frontend\dist; run install.bat or use --dev
goto msg_done
:msg_ui
echo   http://127.0.0.1:%PORT%   API + built UI   (use --dev for hot reload)
goto msg_done
:msg_dev
echo   http://localhost:5173   Vite dev server (hot reload); backend on http://127.0.0.1:%PORT%
:msg_done
echo Sign in with the URL printed in the sonata window (a per-run token). Stop it with stop.bat.
goto end

REM ---- helpers --------------------------------------------------------------------------------------
:is_ours
REM errorlevel 0 only if %SONATA_PID% is alive AND its command line mentions sonata (guards against a
REM recycled PID that now belongs to something else).
powershell -NoProfile -ExecutionPolicy Bypass -Command "$p = Get-CimInstance Win32_Process -Filter ('ProcessId=' + [int]$env:SONATA_PID) -ErrorAction SilentlyContinue; if ($p -and $p.CommandLine -like '*sonata*') { exit 0 } else { exit 1 }" >nul 2>&1
exit /b %ERRORLEVEL%

:usage
echo Usage: start.bat [--dev] [--port N ^| N] [--host HOST] [--open]
echo   (no flag)   single process: API + the built UI on one port (default 8000)
echo   --dev       backend + Vite dev server with hot reload on :5173
echo   --host H    bind address (default 127.0.0.1; set SONATA_TOKEN before binding wider)
echo   --open      open the UI in your browser
goto end

:bad_port
echo [!] invalid port: %PORT%
set "RC=64"
goto end

:not_installed
echo [!] sonata is not installed yet. Run install.bat first.
set "RC=1"
goto end

:already_running
echo [!] sonata is already running (pid %SONATA_PID%). Stop it with stop.bat first.
set "RC=1"
goto end

:launch_failed
echo [!] could not launch sonata (PowerShell's Start-Process returned no process id).
echo     Run it directly instead:  "%SONATA_EXE%" %SONATA_ARGS%
set "RC=1"

:end
if not "%RC%"=="0" if "%INTERACTIVE%"=="1" pause
endlocal & exit /b %RC%
