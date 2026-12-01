@echo off
setlocal
cd /d "%~dp0"

where py.exe >nul 2>nul
if errorlevel 1 (
  echo No se encontro Python en este equipo.
  echo Instala Python 3.12 desde https://www.python.org/downloads/windows/
  echo Durante la instalacion, activa "Add python.exe to PATH".
  pause
  exit /b 1
)

py -3.12 --version >nul 2>nul
if errorlevel 1 (
  echo Se necesita Python 3.12. Instala esa version y vuelve a abrir este archivo.
  echo Descarga oficial: https://www.python.org/downloads/windows/
  pause
  exit /b 1
)

if not exist ".venv\Scripts\python.exe" (
  echo Preparando el entorno local. Esto solo se hace la primera vez.
  py -3.12 -m venv .venv
  if errorlevel 1 goto :failed
  .venv\Scripts\python.exe -m pip install -e .
  if errorlevel 1 goto :failed
)

set "PYTHONPATH=%CD%\src"
set "runner=%~dp0ejecutar-soc-evidence-lab.bat"
start "SOC Evidence Lab" "%ComSpec%" /k ""%runner%""
timeout /t 3 /nobreak >nul
start "" http://127.0.0.1:18081/files.html
echo Se ha abierto el laboratorio en el navegador.
echo Para detenerlo, pulsa Ctrl+C en la ventana "SOC Evidence Lab".
pause
exit /b 0

:failed
echo No se pudo preparar el laboratorio. Comprueba la conexion a Internet y vuelve a intentarlo.
pause
exit /b 1
