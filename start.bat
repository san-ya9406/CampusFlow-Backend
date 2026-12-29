@echo off
title CampusFlow Backend
cd /d "%~dp0"
where node >nul 2>nul
if errorlevel 1 (
  echo Node.js not found. Install the LTS version from https://nodejs.org then run again.
  pause
  exit /b 1
)
node server.js
pause
