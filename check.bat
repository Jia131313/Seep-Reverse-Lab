@echo off
setlocal
chcp 65001 >nul
title Seep Reverse Lab (OMP) - Verifier
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0setup\verify-omp.ps1" %*
set EXIT_CODE=%ERRORLEVEL%
echo.
pause
exit /b %EXIT_CODE%
