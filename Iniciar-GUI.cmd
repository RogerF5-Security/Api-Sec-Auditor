@echo off
REM ---------------------------------------------------------------------------
REM  Iniciador de la GUI de api-sec-auditor (Windows).
REM  Arranca la interfaz grafica sin ventana de consola (pythonw).
REM  Uso solo en auditorias autorizadas. Herramienta defensiva, no destructiva.
REM ---------------------------------------------------------------------------
setlocal
set "ROOT=%~dp0"
set "PY=%ROOT%.venv\Scripts\python.exe"
set "PYW=%ROOT%.venv\Scripts\pythonw.exe"

if not exist "%PY%" (
  echo [!] No se encontro el entorno virtual: %ROOT%.venv
  echo     Crealo con:
  echo         py -3.12 -m venv .venv
  echo         .venv\Scripts\python -m pip install -r requirements.txt customtkinter
  pause
  exit /b 1
)

REM Asegura la dependencia de la GUI (customtkinter) sin ser intrusivo.
"%PY%" -c "import customtkinter" 1>nul 2>nul
if errorlevel 1 (
  echo [*] Instalando customtkinter en el entorno...
  "%PY%" -m pip install customtkinter
)

cd /d "%ROOT%"
start "api-sec-auditor" "%PYW%" -m apisecauditor.gui
endlocal
