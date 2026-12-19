@echo off
setlocal
set "PYTHONUTF8=1"
set "PYEXE=%LOCALAPPDATA%\Programs\Python\Python314\python.exe"
if not exist "%PYEXE%" set "PYEXE=python"
if "%~1"=="" (
  "%PYEXE%" "%~dp0GitHubConnector.py" --start
) else (
  "%PYEXE%" "%~dp0GitHubConnector.py" %*
)
exit /b %errorlevel%