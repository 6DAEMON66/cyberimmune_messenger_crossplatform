@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Run run_windows.bat first to create the virtual environment.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -m pip install -r requirements-build.txt
if errorlevel 1 goto error
".venv\Scripts\python.exe" -m PyInstaller --noconfirm --clean --windowed --name CyberImmuneMessenger --collect-all cryptography main.py
if errorlevel 1 goto error
echo.
echo Build complete. See dist\CyberImmuneMessenger\.
pause
goto end
:error
echo Build failed. Read the error message above.
pause
:end
endlocal
