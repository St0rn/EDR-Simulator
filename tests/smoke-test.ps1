$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root 'bin\edr_sim.exe'
if (-not (Test-Path -LiteralPath $exe)) { throw 'Executable absent. Lance build.bat.' }

$help = (& $exe -h) -join [Environment]::NewLine
if ($LASTEXITCODE -ne 0 -or $help -notmatch 'CybersecurIT' -or
    $help -notmatch 'St0rn' -or $help -notmatch '--scan' -or $help -notmatch '--modules' -or
    $help -notmatch 'sysmon') {
    throw 'Aide incomplete.'
}

$scratch = Join-Path ([IO.Path]::GetTempPath()) "edr-smoke-$([Guid]::NewGuid())"
[void][IO.Directory]::CreateDirectory($scratch)
$process = $null
try {
    $demo = Join-Path $scratch 'demo.json'
    & $exe --scan -m memory -o $demo
    if ($LASTEXITCODE -ne 0) { throw "Demonstration en echec ($LASTEXITCODE)." }
    $json = Get-Content -LiteralPath $demo -Raw | ConvertFrom-Json
    if ($json.target -ne 'EDR Simulator (demo)' -or $json.pid -le 0 -or
        $json.status -ne 'completed') {
        throw 'Rapport de demonstration incoherent.'
    }

    $arguments = '/d /c "ping -n 25 127.0.0.1 >nul"'
    $process = Start-Process -FilePath $env:ComSpec -WindowStyle Hidden -PassThru -ArgumentList $arguments
    Start-Sleep -Milliseconds 500

    $single = Join-Path $scratch 'single.json'
    & $exe $process.Id -m memory -o $single
    if ($LASTEXITCODE -ne 0) { throw "Scan simple en echec ($LASTEXITCODE)." }
    $json = Get-Content -LiteralPath $single -Raw | ConvertFrom-Json
    if ($json.pid -ne $process.Id -or $json.status -ne 'completed' -or
        $json.scan_number -ne 1 -or $json.scan_end_unix -lt $json.scan_start_unix) {
        throw 'Rapport du scan simple incoherent.'
    }
    if ($json.modules[0].PSObject.Properties.Name -notcontains 'diagnostics') {
        throw 'Diagnostics absents du rapport.'
    }

    $continuous = Join-Path $scratch 'continuous.json'
    & $exe $process.Id -m memory -c -i 100 -n 2 -o $continuous
    if ($LASTEXITCODE -ne 0) { throw "Suivi continu en echec ($LASTEXITCODE)." }
    $json = Get-Content -LiteralPath $continuous -Raw | ConvertFrom-Json
    if ($json.status -ne 'completed' -or -not $json.continuous -or $json.scan_number -ne 2) {
        throw 'Le rapport continu doit correspondre au deuxieme scan.'
    }

    $failedScan = Join-Path $scratch 'open-failed.json'
    & $exe '4294967295' -m memory -o $failedScan
    if ($LASTEXITCODE -ne 1) { throw "Code inattendu pour le PID invalide ($LASTEXITCODE)." }
    $json = Get-Content -LiteralPath $failedScan -Raw | ConvertFrom-Json
    if ($json.status -ne 'open_failed' -or -not $json.win32_error) {
        throw 'Le rapport doit contenir l''erreur Win32 d''ouverture.'
    }

    & $exe $process.Id -m memory -o (Join-Path $scratch 'inexistant\rapport.txt')
    if ($LASTEXITCODE -ne 2) { throw "Code inattendu pour l'echec d'ecriture ($LASTEXITCODE)." }
    Write-Host '[OK] Scans, numerotation et codes de sortie verifies.'
} finally {
    if ($process) {
        if (-not $process.HasExited) { $process.Kill() }
        $process.Dispose()
    }
    Remove-Item -LiteralPath $scratch -Recurse -Force
}
