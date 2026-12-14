@echo off
setlocal
title NetScan Local v2.0 - Creada por Ormay Jimenez
cd /d "%~dp0.."

rem Si el usuario pasa argumentos (ej. --cli, --wol), ejecutar con consola visible
if not "%~1"=="" goto :run_console

where pyw >nul 2>nul
if %errorlevel%==0 (
    start "" pyw -3 netscan_local.py
    goto :eof
)

where pythonw >nul 2>nul
if %errorlevel%==0 (
    start "" pythonw netscan_local.py
    goto :eof
)

:run_console
where py >nul 2>nul
if %errorlevel%==0 (
    py -3 netscan_local.py %*
    goto :eof
)

where python >nul 2>nul
if %errorlevel%==0 (
    python netscan_local.py %*
    goto :eof
)

echo No se encontro Python 3 en Windows.
where winget >nul 2>nul
if %errorlevel%==0 (
    echo Instalando Python 3 automaticamente con winget...
    winget install -e --id Python.Python.3.12 --accept-package-agreements --accept-source-agreements
    echo Reinicia este archivo cuando termine la instalacion.
    pause
    goto :eof
)

echo Descarga Python 3 desde https://www.python.org/downloads/ e intentalo de nuevo.
pause
