@echo off
setlocal
set "work=%ProgramData%\DFIR"
if not exist "%work%\" mkdir "%work%" || exit /b 1
icacls "%work%" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" >nul || exit /b 1
copy /y "%~dp0initialize_guest.ps1" "%work%\initialize_guest.ps1" >nul || exit /b 1
if exist "%~dp0monitor-files.json" copy /y "%~dp0monitor-files.json" "%work%\monitor-files.json" >nul || exit /b 1
echo Windows Setup staged the installation files. > "%work%\stage.log"
schtasks.exe /create /tn DFIR-InitializeBase /sc ONLOGON /ru SYSTEM /rl HIGHEST /tr "powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\DFIR\initialize_guest.ps1" /f >> "%work%\stage.log" 2>&1 || exit /b 1
exit /b 0
