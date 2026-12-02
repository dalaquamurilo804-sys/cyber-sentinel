@echo off
cd /d "%~dp0"
set PY=python
if exist "D:\claude-teste-electron\python\python.exe" set PY=D:\claude-teste-electron\python\python.exe
"%PY%" -X utf8 cyber_sentinel.py painel
pause
