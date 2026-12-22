@echo off
rem Start Vaelqairn and Demo Bank. Runs start.ps1 (see it for options, e.g. start.cmd -NoBrowser).
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0start.ps1" %*
if errorlevel 1 pause
