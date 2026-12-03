@echo off
cd /d "%~dp0"
echo [EDR] Verification et compilation - sans installation automatique sans accord
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0installer.ps1"
if errorlevel 1 (
  echo.
  echo Si les outils MSVC manquent, utiliser :
  echo powershell -NoProfile -ExecutionPolicy Bypass -File installer.ps1 -InstallPrerequisites
)
pause
