@echo off
REM Optional: build a single-file Windows executable (needs: pip install pyinstaller)
cd /d "%~dp0"
pyinstaller --noconfirm --onefile --windowed --name SOC_Toolkit --add-data "sample_data;sample_data" --add-data "tests;tests" run.py
echo Done. See dist\SOC_Toolkit.exe
pause
