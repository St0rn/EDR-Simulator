#Requires -Version 5.1
[CmdletBinding()]
param([switch]$InstallPrerequisites, [switch]$SkipBuild)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location -LiteralPath $root
function Log($message) { Write-Host "[EDR] $message" }
if (-not [Environment]::Is64BitOperatingSystem) { throw 'Windows x64 est requis.' }
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'Windows est requis.' }
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
function Find-VS {
  if (Test-Path $vswhere) {
    $path = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if ($LASTEXITCODE -eq 0 -and $path) { return ($path | Select-Object -First 1) }
  }
  return $null
}
Log 'Verification des outils C++ MSVC...'
$vs = Find-VS
if (-not $vs) {
  Log 'Outils Microsoft C++ absents.'
  if (-not $InstallPrerequisites) {
    Write-Host 'Relancer avec -InstallPrerequisites pour demander installation via winget.'
    exit 2
  }
  if (-not (Get-Command winget -ErrorAction SilentlyContinue)) { throw 'winget introuvable. Installer Visual Studio Build Tools manuellement : https://visualstudio.microsoft.com/downloads/' }
  Write-Host 'Installation officielle Visual Studio Build Tools (consentement et UAC eventuels).'
  & winget install --id Microsoft.VisualStudio.2022.BuildTools --exact --source winget --accept-package-agreements --accept-source-agreements --override '--quiet --wait --norestart --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended'
  if ($LASTEXITCODE -ne 0) { throw "Echec de winget: $LASTEXITCODE" }
  $vs = Find-VS
  if (-not $vs) { throw 'MSVC introuvable apres installation. Verifier les composants Desktop development with C++.' }
}
Log "MSVC detecte : $vs"
if ($SkipBuild) { exit 0 }
$vcvars = Join-Path $vs 'VC\Auxiliary\Build\vcvars64.bat'
if (-not (Test-Path $vcvars)) { throw "vcvars64.bat introuvable : $vcvars" }
Log 'Compilation x64...'
# Ne pas imbriquer des guillemets PowerShell/CMD avec des chemins comportant des espaces.
# Le script CMD est lance par son nom depuis le repertoire du projet.
$runner = Join-Path $root 'build-msvc.cmd'
if (-not (Test-Path -LiteralPath $runner)) { throw "Script de compilation introuvable : $runner" }
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = Join-Path $env:SystemRoot 'System32\cmd.exe'
$psi.Arguments = '/d /c build-msvc.cmd'
$psi.WorkingDirectory = $root
$psi.UseShellExecute = $false
$psi.EnvironmentVariables['EDR_VCVARS64'] = $vcvars
$process = [System.Diagnostics.Process]::Start($psi)
$process.WaitForExit()
if ($process.ExitCode -ne 0) { throw "Compilation echouee: $($process.ExitCode)" }
Log 'Compilation terminee. Executable : bin\edr_sim.exe'
Log 'Essai : .\bin\edr_sim.exe notepad.exe -o scan.json'
