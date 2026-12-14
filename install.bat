@echo off
REM sonata installer (Windows). Idempotent: re-run any time to update dependencies.
REM
REM   install.bat                 backend venv + editable install (with test extras) + frontend deps + UI build
REM   install.bat --prod          runtime dependencies only (no pytest / dev extras)
REM   install.bat --no-frontend   skip Node entirely (API only, or serve a UI built elsewhere)
REM
REM Exit codes: 0 ok, 1 an install step failed, 2 Python missing/too old, 3 Node missing/too old, 64 bad usage
setlocal EnableExtensions

set "ROOT=%~dp0"
set "EXTRAS=[dev]"
set "FRONTEND=1"
set "UI_BUILT=0"
set "RC=0"

REM Pause before exiting only when double-clicked from Explorer (the console would vanish otherwise);
REM never from a terminal, a script or CI.
set "INTERACTIVE=0"
echo %CMDCMDLINE% | findstr /i /c:"%~nx0" >nul 2>&1 && set "INTERACTIVE=1"
if defined CI set "INTERACTIVE=0"
if "%INTERACTIVE%"=="1" powershell -NoProfile -Command "if ([Console]::IsInputRedirected) { exit 1 }" >nul 2>&1 || set "INTERACTIVE=0"

:parse
if "%~1"=="" goto parsed
if /i "%~1"=="--prod" set "EXTRAS=" & shift & goto parse
if /i "%~1"=="--no-frontend" set "FRONTEND=0" & shift & goto parse
if /i "%~1"=="--help" goto usage
if /i "%~1"=="-h" goto usage
echo [!] unknown option: %~1
set "RC=64"
goto usage
:parsed

REM ---- prerequisites --------------------------------------------------------------------------------
set "PY="
python -c "import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)" >nul 2>&1 && set "PY=python"
if not defined PY py -3 -c "import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)" >nul 2>&1 && set "PY=py -3"
if not defined PY goto no_python
for /f "delims=" %%v in ('%PY% -c "import platform; print(platform.python_version())"') do echo Python  %%v

if "%FRONTEND%"=="0" goto backend
where node >nul 2>&1 || goto no_node
where npm >nul 2>&1 || goto no_node
node -e "process.exit(Number(process.versions.node.split('.')[0]) >= 18 ? 0 : 1)" >nul 2>&1 || goto old_node
for /f "delims=" %%v in ('node -v') do echo Node    %%v

REM ---- backend --------------------------------------------------------------------------------------
:backend
echo.
echo ==^> Backend: virtualenv (backend\.venv)
cd /d "%ROOT%backend" || goto failed
if exist ".venv\Scripts\python.exe" (
  echo reusing backend\.venv
) else (
  %PY% -m venv .venv || goto failed
  echo created backend\.venv
)

echo.
echo ==^> Backend: pip install -e ".%EXTRAS%"  (registers the `sonata` command)
".venv\Scripts\python.exe" -m pip install --quiet --disable-pip-version-check --upgrade pip || goto failed
".venv\Scripts\python.exe" -m pip install --quiet --disable-pip-version-check -e ".%EXTRAS%" || goto failed
echo installed: backend\.venv\Scripts\sonata.exe

REM ---- frontend -------------------------------------------------------------------------------------
if "%FRONTEND%"=="0" goto done
cd /d "%ROOT%frontend" || goto failed
set "NPM_INSTALL=install"
if exist package-lock.json set "NPM_INSTALL=ci"
echo.
echo ==^> Frontend: npm %NPM_INSTALL%
call npm %NPM_INSTALL% --no-audit --no-fund --loglevel=error || goto failed

REM Build the SPA so the backend serves the UI itself (single-process mode: one port, no Node at runtime).
REM Non-fatal: dev mode (Vite) works without a build.
echo.
echo ==^> Frontend: npm run build  (to frontend\dist)
call npm run build --silent && set "UI_BUILT=1"
if "%UI_BUILT%"=="0" echo [!] frontend build failed - dev mode (start.bat --dev) still works; single-process mode will not.

REM ---- next steps -----------------------------------------------------------------------------------
:done
echo.
echo Done. Next steps:
if "%UI_BUILT%"=="1" echo   start.bat                 run sonata (API + built UI)       http://127.0.0.1:8000
if "%FRONTEND%"=="1" echo   start.bat --dev           backend + Vite hot reload         http://localhost:5173
if "%FRONTEND%"=="0" echo   start.bat                 run the API only                  http://127.0.0.1:8000/docs
echo   stop.bat                  stop it
if defined EXTRAS echo   backend\.venv\Scripts\sonata.exe test     run the backend test suite
echo   backend\.venv\Scripts\sonata.exe doctor   check runtimes, CLIs and configuration
goto end

:usage
echo Usage: install.bat [--prod] [--no-frontend]
echo   --prod          runtime dependencies only (no pytest / dev extras)
echo   --no-frontend   skip Node entirely (API only, or serve a UI built elsewhere)
goto end

:no_python
echo [!] Python 3.11 or newer was not found on PATH (tried `python` and `py -3`).
echo     Install it from https://www.python.org/downloads/ (tick "Add python.exe to PATH") and re-run.
set "RC=2"
goto end

:no_node
echo [!] Node.js 18 or newer (with npm) was not found on PATH.
echo     Install it from https://nodejs.org/ - or re-run with --no-frontend.
set "RC=3"
goto end

:old_node
for /f "delims=" %%v in ('node -v') do echo [!] Node.js %%v is too old; version 18 or newer is required.
echo     Upgrade from https://nodejs.org/ - or re-run with --no-frontend.
set "RC=3"
goto end

:failed
echo.
echo [!] install failed - see the output above. Fix the problem and re-run install.bat (it is safe to repeat).
set "RC=1"

:end
if "%INTERACTIVE%"=="1" pause
endlocal & exit /b %RC%
