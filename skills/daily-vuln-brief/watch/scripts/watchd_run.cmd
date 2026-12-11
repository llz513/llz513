@echo off
rem 2026-12-11: 全部按本文件所在目录解析，项目搬到任何位置都能跑
setlocal
set "HERE=%~dp0"
cd /d "%HERE%"
set "PY=python"
where python >nul 2>nul
if errorlevel 1 if exist "%USERPROFILE%\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe" set "PY=%USERPROFILE%\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe"
"%PY%" "%HERE%guard.py" >> "%HERE%..\logs\sched.log" 2>&1
