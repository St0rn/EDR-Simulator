$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root 'bin\edr_sim.exe'
if (-not (Test-Path -LiteralPath $exe)) { throw 'Executable absent. Lance build.bat.' }

$help = (& $exe -h) -join [Environment]::NewLine
if ($LASTEXITCODE -ne 0 -or $help -notmatch 'CybersecurIT' -or
    $help -notmatch 'St0rn' -or $help -notmatch '--scan' -or $help -notmatch '--compare' -or
    $help -notmatch '--rules' -or $help -notmatch '--modules' -or
    $help -notmatch 'sysmon') {
    throw 'Aide incomplete.'
}

$scratch = Join-Path ([IO.Path]::GetTempPath()) "edr-smoke-$([Guid]::NewGuid())"
[void][IO.Directory]::CreateDirectory($scratch)
$process = $null
$process2 = $null
try {
    $benign = Join-Path $scratch 'benign.exe'
    Copy-Item -LiteralPath $exe -Destination $benign
    $rule = Join-Path $scratch 'rules.txt'
    $hash = (Get-FileHash -LiteralPath $benign -Algorithm SHA256).Hash.ToLowerInvariant()
    Set-Content -LiteralPath $rule -Encoding ASCII -Value @(
        "sha256:$hash smoke-test", "sha256:$hash smoke-test")
    $fileReport = Join-Path $scratch 'file.json'
    $console = (& $exe --scan $benign --rules $rule -m memory,amsi -o $fileReport) -join [Environment]::NewLine
    if ($LASTEXITCODE -ne 0) { throw "Scan de fichier en echec ($LASTEXITCODE)." }
    $json = Get-Content -LiteralPath $fileReport -Raw | ConvertFrom-Json
    $ioc = $json.summary.deduplicated_alerts | Where-Object category -eq 'ANTIVIRUS:IOC_MATCH'
    if (-not $ioc -or $ioc.occurrences -ne 2 -or
        $ioc.evasion_penalty -ne 100 -or $json.summary.evasion_score_percent -ne 0) {
        throw 'Correspondance IOC, deduplication ou score incoherent.'
    }
    if ($json.modules.name -notcontains 'AMSI Startup Monitor') {
        throw 'La surveillance AMSI de demarrage n''a pas ete executee.'
    }
    if ($console -notmatch 'Evasion score: 0%') {
        throw 'Score console incoherent avec le JSON.'
    }

    $amsiSample = Join-Path $scratch 'amsi-indicator.exe'
    Copy-Item -LiteralPath $exe -Destination $amsiSample
    $stream = [IO.File]::Open($amsiSample, [IO.FileMode]::Append, [IO.FileAccess]::Write)
    try {
        $marker = [Text.Encoding]::ASCII.GetBytes('AmsiScanBuffer')
        $stream.Write($marker, 0, $marker.Length)
        $patch = [byte[]](0xB8, 0x57, 0x00, 0x07, 0x80, 0xC3)
        $stream.Write($patch, 0, $patch.Length)
    } finally {
        $stream.Dispose()
    }
    $amsiReport = Join-Path $scratch 'amsi-indicator.json'
    & $exe --scan $amsiSample -m amsi -o $amsiReport
    if ($LASTEXITCODE -ne 0) { throw "Scan AMSI synthetique en echec ($LASTEXITCODE)." }
    $amsiJson = Get-Content -LiteralPath $amsiReport -Raw | ConvertFrom-Json
    if ($amsiJson.summary.deduplicated_alerts.category -notcontains
        'ANTIVIRUS:AMSI_BYPASS_INDICATOR') {
        throw 'Indicateur statique de contournement AMSI absent.'
    }

    $textReport = Join-Path $scratch 'file.txt'
    & $exe --scan $benign --rules $rule -m memory,amsi -o $textReport
    if ($LASTEXITCODE -ne 0 -or
        (Get-Content -LiteralPath $textReport -Raw) -notmatch 'EVASION SCORE: 0%') {
        throw 'Score TXT incoherent avec le JSON.'
    }

    $truncated = Join-Path $scratch 'truncated.exe'
    [IO.File]::WriteAllBytes($truncated, [byte[]](0x4d, 0x5a, 0, 0))
    $truncatedReport = Join-Path $scratch 'truncated.json'
    & $exe --scan $truncated -o $truncatedReport
    if ($LASTEXITCODE -ne 1) { throw 'Un PE tronque ne doit pas etre executable.' }
    $json = Get-Content -LiteralPath $truncatedReport -Raw | ConvertFrom-Json
    if ($json.summary.deduplicated_alerts.category -notcontains 'ANTIVIRUS:PE_ANOMALY') {
        throw 'Anomalie PE tronquee absente.'
    }

    $missingReport = Join-Path $scratch 'missing.json'
    & $exe --scan (Join-Path $scratch 'missing.exe') -o $missingReport
    if ($LASTEXITCODE -ne 1) { throw 'Un chemin inaccessible doit echouer.' }
    $json = Get-Content -LiteralPath $missingReport -Raw | ConvertFrom-Json
    if ($json.summary.evasion_score_percent -ne $null -or $json.status -ne 'no_checks') {
        throw 'Diagnostic de fichier inaccessible incoherent.'
    }

    $arguments = '/d /c "ping -n 25 127.0.0.1 >nul"'
    $process = Start-Process -FilePath $env:ComSpec -WindowStyle Hidden -PassThru -ArgumentList $arguments
    $process2 = Start-Process -FilePath $env:ComSpec -WindowStyle Hidden -PassThru -ArgumentList $arguments
    Start-Sleep -Milliseconds 500

    $compare = Join-Path $scratch 'compare.json'
    $compareConsole = (& $exe --compare $process.Id $process2.Id -m memory -o $compare) -join [Environment]::NewLine
    if ($LASTEXITCODE -ne 0) { throw "Comparaison en echec ($LASTEXITCODE)." }
    $comparison = Get-Content -LiteralPath $compare -Raw | ConvertFrom-Json
    if ($comparison.mode -ne 'compare' -or $comparison.left.pid -ne $process.Id -or
        $comparison.right.pid -ne $process2.Id -or
        $comparison.left.PSObject.Properties.Name -notcontains 'evasion_score_percent' -or
        $compareConsole -notmatch 'EVASION COMPARISON') {
        throw 'Rapport de comparaison incoherent.'
    }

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
    Write-Host '[OK] Fichier, IOC, AMSI, PE tronque, PID, comparaison, exports et codes verifies.'
} finally {
    if ($process) {
        if (-not $process.HasExited) { $process.Kill() }
        $process.Dispose()
    }
    if ($process2) {
        if (-not $process2.HasExited) { $process2.Kill() }
        $process2.Dispose()
    }
    Remove-Item -LiteralPath $scratch -Recurse -Force
}
