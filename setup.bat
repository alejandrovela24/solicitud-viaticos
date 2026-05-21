@echo off
echo ============================================
echo   Envio de Viaticos - TelcoNet - SETUP
echo ============================================
echo.

python --version >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Python no esta instalado.
    echo Descargue Python desde https://python.org y vuelva a intentar.
    pause
    exit /b 1
)

echo [1/3] Creando entorno virtual...
python -m venv venv
if errorlevel 1 ( echo [ERROR] No se pudo crear el entorno virtual. & pause & exit /b 1 )

echo [2/3] Activando entorno virtual...
call venv\Scripts\activate.bat

echo [3/3] Instalando dependencias...
pip install -q -r requirements.txt
if errorlevel 1 ( echo [ERROR] Fallo la instalacion de dependencias. & pause & exit /b 1 )

echo.
echo ============================================
echo   Setup completado exitosamente!
echo   Ejecute start.bat para iniciar la app.
echo ============================================
pause
