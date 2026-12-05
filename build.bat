@echo off
cd /d "%~dp0"
echo Installing requirements...
python -m pip install --upgrade cryptography pyinstaller
if errorlevel 1 (
  echo.
  echo Python or pip was not found. Install Python from python.org and tick "Add Python to PATH".
  pause
  exit /b 1
)
echo.
echo Building FolderLocker.exe ...
python -m PyInstaller --onefile --windowed --name FolderLocker folder_locker_gui.py
if errorlevel 1 (
  echo Build failed.
  pause
  exit /b 1
)
echo.
echo Done! Your program is here: dist\FolderLocker.exe
pause
