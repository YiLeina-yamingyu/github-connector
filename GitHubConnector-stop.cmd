@echo off
setlocal
set "PYTHONUTF8=1"
set "PYEXE=%LOCALAPPDATA%\Programs\Python\Python314\python.exe"
if not exist "%PYEXE%" set "PYEXE=python"
"%PYEXE%" "%~dp0GitHubConnector.py" --stop
exit /b %errorlevel%