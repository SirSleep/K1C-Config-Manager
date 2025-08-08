@echo off
setlocal
echo Installing dependencies...
py -m pip install pyinstaller
py -m pip install --upgrade pip
py -m pip install -r requirements.txt
echo Building single-file EXE...
py -m PyInstaller --onefile --noconsole k1c_cfg_tool.py
echo Done. Find the EXE in the "dist" folder as k1c_cfg_tool.exe
pause
