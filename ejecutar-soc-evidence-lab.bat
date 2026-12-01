@echo off
cd /d "%~dp0"
set "PYTHONPATH=%CD%\src"
.venv\Scripts\python.exe -m soc_evidence_lab.main --serve --port 18081
if errorlevel 1 pause
