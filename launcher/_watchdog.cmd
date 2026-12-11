@echo off
rem 2026-12-11: resolve paths relative to this file so the whole folder can move.
setlocal
set "HERE=%~dp0"
set "NODE=node"
where node >nul 2>nul
if errorlevel 1 if exist "%ProgramFiles%\nodejs\node.exe" set "NODE=%ProgramFiles%\nodejs\node.exe"
"%NODE%" "%HERE%scripts\watchdog.mjs"
