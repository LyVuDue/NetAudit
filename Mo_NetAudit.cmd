@echo off
title NetAudit (127.0.0.1:4101)
cd /d "%~dp0"
node server.js --open
pause
