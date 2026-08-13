@echo off
title SteamIntel OSINT
setlocal
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0steamintel.ps1" %*
endlocal