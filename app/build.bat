@echo off
REM Builds SWGSourceControl.exe (needs Python 3.8+ from python.org)
py -m pip install --upgrade pyinstaller || goto :err
py -m PyInstaller --onefile --windowed --name SWGSourceControl swgsource_control.py || goto :err
echo.
echo Done: dist\SWGSourceControl.exe
pause
exit /b 0
:err
echo Build failed.
pause
exit /b 1
