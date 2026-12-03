@echo off
setlocal EnableExtensions DisableDelayedExpansion
cd /d "%~dp0" || exit /b 1

if /i "%VSCMD_ARG_TGT_ARCH%"=="x64" if defined VCToolsInstallDir goto check_sdk

if not defined EDR_VCVARS64 call :find_vcvars
if not defined EDR_VCVARS64 (
  echo [ERROR] Outils C++ MSVC x64 absents. Lancez INSTALLER.bat pour le diagnostic.
  exit /b 1
)
if not exist "%EDR_VCVARS64%" (
  echo [ERROR] vcvars64.bat introuvable : "%EDR_VCVARS64%"
  exit /b 1
)

if defined VSCMD_VER (
  for %%I in ("%EDR_VCVARS64%") do call "%%~dpIvcvarsall.bat" /clean_env
  if errorlevel 1 (
    echo [ERROR] Ouvrez un nouveau cmd.exe ou une invite x64 Native Tools.
    exit /b 1
  )
)

echo [EDR] Initialisation environnement Visual Studio x64...
call "%EDR_VCVARS64%"
if errorlevel 1 (
  echo [ERROR] Impossible d'initialiser MSVC.
  exit /b 1
)

:check_sdk
if /i not "%VSCMD_ARG_TGT_ARCH%"=="x64" (
  echo [ERROR] La cible MSVC x64 est requise.
  exit /b 1
)
set "MSVC_HOST=%VSCMD_ARG_HOST_ARCH%"
if not defined MSVC_HOST set "MSVC_HOST=x64"
if /i "%MSVC_HOST%"=="amd64" set "MSVC_HOST=x64"
for %%I in ("%VCToolsInstallDir%\bin\Host%MSVC_HOST%\x64\cl.exe") do set "MSVC_CL=%%~fI"
if not exist "%MSVC_CL%" (
  echo [ERROR] Compilateur x64 introuvable : "%MSVC_CL%"
  exit /b 1
)

rem Valider que le Windows SDK selectionne est complet avant de compiler.
if not defined WindowsSdkDir (
  echo [ERROR] WindowsSdkDir non defini apres vcvars64.
  exit /b 3
)
if not defined WindowsSDKVersion (
  echo [ERROR] WindowsSDKVersion non defini apres vcvars64.
  exit /b 3
)
for %%I in ("%WindowsSdkDir%\Include\%WindowsSDKVersion%\shared") do set "SDK_SHARED=%%~fI"
echo [EDR] Windows SDK utilise : "%SDK_SHARED%"
if not exist "%SDK_SHARED%\specstrings.h" (
  echo [ERROR] specstrings.h absent du SDK selectionne.
  exit /b 3
)
if not exist "%SDK_SHARED%\specstrings_strict.h" (
  echo [ERROR] specstrings_strict.h absent du Windows SDK selectionne.
  echo [EDR] Le SDK est incomplet ou une version incorrecte est selectionnee.
  echo [EDR] Ouvrez Visual Studio Installer, choisissez Modifier, puis reparez
  echo [EDR] le composant Windows 11 SDK 10.0.26100.0 ou installez un SDK complet.
  echo [EDR] Consultez DIAGNOSTIC-SDK.md pour les commandes de verification.
  exit /b 3
)
echo [EDR] En-tetes SDK verifies.
if not exist "bin" mkdir "bin"
if not exist "bin" exit /b 1

echo [EDR] Compilation MSVC x64...
echo [EDR] Compilateur : "%MSVC_CL%"
"%MSVC_CL%" /nologo /EHsc /std:c++17 /utf-8 /O2 /W3 /DWIN32_LEAN_AND_MEAN /I"src" "src\main.cpp" /Fe"bin\edr_sim.exe" /Fo"bin\main.obj" /link /MACHINE:X64 psapi.lib dbghelp.lib advapi32.lib shell32.lib bcrypt.lib wintrust.lib crypt32.lib
if errorlevel 1 exit /b 1
if not exist "bin\edr_sim.exe" exit /b 1
echo [OK] bin\edr_sim.exe
exit /b 0

:find_vcvars
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" exit /b 1
for /f "usebackq delims=" %%I in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -find VC\Auxiliary\Build\vcvars64.bat`) do set "EDR_VCVARS64=%%I"
exit /b 0
