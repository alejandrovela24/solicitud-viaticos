@echo off
echo ============================================
echo   Envio de Viaticos - TelcoNet
echo   http://127.0.0.1:5000
echo   Presione Ctrl+C para detener
echo ============================================
echo.

if not exist "venv" (
    echo El entorno virtual no existe. Ejecutando setup...
    call setup.bat
)

call venv\Scripts\activate.bat
python app.py
pause
