<#
  Iniciador de la GUI de api-sec-auditor (PowerShell).
  Arranca la interfaz grafica sin ventana de consola (pythonw).
  Uso solo en auditorias autorizadas. Herramienta defensiva, no destructiva.
#>
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$py   = Join-Path $root ".venv\Scripts\python.exe"
$pyw  = Join-Path $root ".venv\Scripts\pythonw.exe"

if (-not (Test-Path $py)) {
  Write-Host "[!] No se encontro el entorno virtual: $root\.venv" -ForegroundColor Yellow
  Write-Host "    Crealo con:"
  Write-Host "        py -3.12 -m venv .venv"
  Write-Host "        .venv\Scripts\python -m pip install -r requirements.txt customtkinter"
  exit 1
}

# Asegura la dependencia de la GUI (customtkinter) sin ser intrusivo.
& $py -c "import customtkinter" 2>$null
if ($LASTEXITCODE -ne 0) {
  Write-Host "[*] Instalando customtkinter en el entorno..." -ForegroundColor Cyan
  & $py -m pip install customtkinter
}

$exe = if (Test-Path $pyw) { $pyw } else { $py }
Start-Process -FilePath $exe -ArgumentList "-m","apisecauditor.gui" -WorkingDirectory $root
