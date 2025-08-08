# K1C Printer Config Tool

A standalone GUI for downloading/uploading `.cfg` and managing the Creality Helper Script for K1-K1C printers.

## Features
- Auto network scan to locate the printer by IP.(ssh port, with K1C confirmation, might not work with v3, who knows try it)
- Download / Upload `.cfg` directly over SSH.
- Edit .cfg direcly in program
- Install Helper Script from ''GitHubGuilouz Creality-Helper-Script''
- Upload helper `.sh` or `.zip` directly to the printer.(offline mode)
- Open helper menu in a terminal session, one button press.

⚠️ DO NOT REMOVE POWER DURING ANY ACTION WITH THIS PROGRAM!  
⚠️ After uploading or changing settings, it is recommended to power the printer OFF and ON.
This MAY work if you are lucky, it'll also maybe make your printer explode, what do i know.
Use at your risk! Use at your risk! Use at your risk! Use at your risk! 

## Requirements (source build)
-  Python 3.13.6+
- `paramiko` (install with `pip install -r requirements.txt`)
- `pyinstaller` (for building an `.exe`)

## If youre not tech inclined, use the newest release .exe to skip the build.

## Build instructions
Use the Build.bat to install dependensies automatically or:
```bash
pip install -r requirements.txt
pyinstaller --onefile --noconsole K1C-Config-Manager.py