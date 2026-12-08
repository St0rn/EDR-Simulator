$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root 'bin\edr_sim.exe'
if (-not (Test-Path -LiteralPath $exe)) { throw 'Executable absent. Lance build.bat.' }

$help = (& $exe -h) -join [Environment]::NewLine
if ($LASTEXITCODE -ne 0 -or $help -notmatch 'CybersecurIT' -or
    $help -notmatch 'St0rn' -or $help -notmatch '--scan' -or $help -notmatch '--compare' -or
    $help -notmatch '--rules' -or $help -notmatch '--modules' -or
    $help -notmatch 'sysmon' -or $help -notmatch '--monitor' -or
    $help -notmatch '--args') {
    throw 'Aide incomplete.'
}

$scratch = Join-Path ([IO.Path]::GetTempPath()) "edr-smoke-$([Guid]::NewGuid())"
[void][IO.Directory]::CreateDirectory($scratch)
$process = $null
$process2 = $null
$process3 = $null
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
    $unsigned = $json.summary.deduplicated_alerts | Where-Object {
        $_.category -eq 'ANTIVIRUS:PE_ANOMALY' -and
        $_.observed -match 'absence ne constitue pas'
    }
    if (-not $ioc -or $ioc.occurrences -ne 2 -or
        $ioc.evasion_penalty -ne 100 -or $json.summary.evasion_score_percent -ne 0) {
        throw 'Correspondance IOC, deduplication ou score incoherent.'
    }
    if (-not $unsigned -or @($unsigned).Count -ne 1 -or $unsigned.evasion_penalty -ne 5) {
        throw 'Fichier non signe: penalite ou deduplication incoherente.'
    }
    $penaltySum = ($json.summary.deduplicated_alerts |
        Measure-Object -Property evasion_penalty -Sum).Sum
    $expectedScore = [Math]::Max(0, 100 - [int]$penaltySum)
    if ($json.summary.evasion_score_percent -ne $expectedScore) {
        throw 'Calcul final de l''Evasion score incoherent.'
    }
    if ($json.modules.name -notcontains 'AMSI Monitor') {
        throw 'La surveillance AMSI de demarrage n''a pas ete executee.'
    }
    if ($console -notmatch 'Evasion score: 0%') {
        throw 'Score console incoherent avec le JSON.'
    }
    $summaryConsole = ($console -split 'DETECTION SUMMARY', 2)[1]
    $summaryTargetCount = [regex]::Matches(
        $summaryConsole, [regex]::Escape($benign)).Count
    if (-not $summaryConsole -or $summaryTargetCount -ne 1 -or
        $summaryConsole -notmatch 'Module\s+:' -or
        $summaryConsole -notmatch 'Observation\s+:' -or
        $summaryConsole -notmatch 'Occurrences\s+:') {
        throw 'Presentation du bilan console incoherente ou chemin cible repete.'
    }

    $signedReport = Join-Path $scratch 'signed-system-file.json'
    & $exe --scan $env:ComSpec -m amsi -o $signedReport
    if ($LASTEXITCODE -ne 0) { throw "Scan du fichier signe en echec ($LASTEXITCODE)." }
    $signedJson = Get-Content -LiteralPath $signedReport -Raw | ConvertFrom-Json
    if ($signedJson.summary.deduplicated_alerts.category -contains 'ANTIVIRUS:PE_ANOMALY' -or
        (($signedJson.modules.diagnostics -join ' ') -notmatch 'ne garantit pas')) {
        throw 'Un fichier signe a ete considere fiable ou non signe a tort.'
    }

    # Raw rule names and short byte patterns are not sufficient evidence. This
    # fixture specifically guards against self-signature and substring matches.
    $overlaySample = Join-Path $scratch 'raw-overlay.exe'
    Copy-Item -LiteralPath $exe -Destination $overlaySample
    $stream = [IO.File]::Open($overlaySample, [IO.FileMode]::Append, [IO.FileAccess]::Write)
    try {
        $marker = [Text.Encoding]::ASCII.GetBytes('AmsiScanBuffer')
        $stream.Write($marker, 0, $marker.Length)
        $patch = [byte[]](0xB8, 0x57, 0x00, 0x07, 0x80, 0xC3)
        $stream.Write($patch, 0, $patch.Length)
        $capabilities = [Text.Encoding]::ASCII.GetBytes(
            'VirtualAlloc VirtualProtect CreateRemoteThread NtAllocateVirtualMemory ' +
            'WriteProcessMemory amsi.dll lsass.exe MiniDumpWriteDump ' +
            'powershell.exe CurrentVersion\Run IsDebuggerPresent VMware')
        $stream.Write($capabilities, 0, $capabilities.Length)
    } finally {
        $stream.Dispose()
    }
    $overlayReport = Join-Path $scratch 'raw-overlay.json'
    & $exe --scan $overlaySample -m amsi -o $overlayReport
    if ($LASTEXITCODE -ne 0) { throw "Scan overlay synthetique en echec ($LASTEXITCODE)." }
    $overlayJson = Get-Content -LiteralPath $overlayReport -Raw | ConvertFrom-Json
    if ($overlayJson.summary.deduplicated_alerts.category -contains
            'ANTIVIRUS:AMSI_BYPASS_INDICATOR' -or
        ($overlayJson.summary.deduplicated_alerts.observed -join ' ') -match
            'import "IsDebuggerPresent"') {
        throw 'Une chaine brute ou une signature embarquee a produit un faux positif.'
    }

    foreach ($category in @('ANTIVIRUS:SUSPICIOUS_COMMAND',
        'ANTIVIRUS:PERSISTENCE_INDICATOR', 'ANTIVIRUS:CREDENTIAL_INDICATOR',
        'ANTIVIRUS:ANTI_ANALYSIS_INDICATOR')) {
        if ($overlayJson.summary.deduplicated_alerts.category -notcontains $category) {
            throw "Signal statique absent: $category"
        }
    }

    # Positive managed AMSI indicator: the CLR metadata requirement prevents the
    # scanner's own native rule strings from matching while preserving the rule.
    $csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    if (-not (Test-Path -LiteralPath $csc)) {
        $csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319\csc.exe'
    }
    if (-not (Test-Path -LiteralPath $csc)) { throw 'Compilateur C# de test absent.' }
    $managedSource = Join-Path $scratch 'managed-amsi.cs'
    $managedAmsi = Join-Path $scratch 'managed-amsi.exe'
    Set-Content -LiteralPath $managedSource -Encoding ASCII -Value @'
internal static class Program {
    private const string TypeName = "AmsiUtils";
    private const string FieldName = "amsiInitFailed";
    public static int Main() { System.GC.KeepAlive(TypeName + FieldName); return 0; }
}
'@
    & $csc /nologo /target:exe "/out:$managedAmsi" $managedSource
    if ($LASTEXITCODE -ne 0) { throw 'Compilation du fixture AMSI impossible.' }
    $amsiReport = Join-Path $scratch 'managed-amsi.json'
    & $exe --scan $managedAmsi -m amsi -o $amsiReport
    if ($LASTEXITCODE -ne 0) { throw "Scan AMSI gere en echec ($LASTEXITCODE)." }
    $amsiJson = Get-Content -LiteralPath $amsiReport -Raw | ConvertFrom-Json
    if ($amsiJson.summary.deduplicated_alerts.category -notcontains
            'ANTIVIRUS:AMSI_BYPASS_INDICATOR') {
        throw 'Indicateur AMSI gere confirme absent.'
    }

    # A controlled private RWX region contains a complete canonical x64 syscall
    # stub. This validates SYSC-002/SYSC-005 without executing the stub.
    $syscallSource = Join-Path $scratch 'syscall-fixture.cs'
    $syscallFixture = Join-Path $scratch 'syscall-fixture.exe'
    Set-Content -LiteralPath $syscallSource -Encoding ASCII -Value @'
using System;
using System.Runtime.InteropServices;
using System.Threading;
internal static class Program {
    [DllImport("kernel32.dll", SetLastError=true)]
    private static extern IntPtr VirtualAlloc(IntPtr address, UIntPtr size,
        uint allocationType, uint protection);
    public static int Main() {
        byte[] stub = { 0x4c, 0x8b, 0xd1, 0xb8, 0x18, 0, 0, 0,
                        0x0f, 0x05, 0xc3 };
        IntPtr memory = VirtualAlloc(IntPtr.Zero, (UIntPtr)4096, 0x3000, 0x40);
        if (memory == IntPtr.Zero) return 2;
        Marshal.Copy(stub, 0, memory, stub.Length);
        Thread.Sleep(15000);
        return 0;
    }
}
'@
    & $csc /nologo /platform:x64 /target:exe "/out:$syscallFixture" $syscallSource
    if ($LASTEXITCODE -ne 0) { throw 'Compilation du fixture syscall impossible.' }
    $process3 = Start-Process -FilePath $syscallFixture -PassThru
    Start-Sleep -Milliseconds 500
    $syscallReport = Join-Path $scratch 'syscall.json'
    & $exe $process3.Id -m memory,syscall -o $syscallReport
    if ($LASTEXITCODE -ne 0) { throw 'Scan du fixture syscall en echec.' }
    $syscallJson = Get-Content -LiteralPath $syscallReport -Raw | ConvertFrom-Json
    $syscallObservation = ($syscallJson.summary.deduplicated_alerts.observed -join ' ')
    if ($syscallJson.summary.deduplicated_alerts.category -notcontains 'SYSCALL:STUB' -or
        $syscallObservation -notmatch 'SYSC-005/SYSC-002') {
        throw 'Detection SYSC-002/SYSC-005 absente.'
    }

    $monitorReport = Join-Path $scratch 'monitor.json'
    & $exe --monitor $syscallFixture --args "smoke monitor" -i 100 -n 20 `
        -m memory,syscall -o $monitorReport
    if ($LASTEXITCODE -ne 0) { throw 'Mode --monitor en echec.' }
    $monitorJson = Get-Content -LiteralPath $monitorReport -Raw | ConvertFrom-Json
    if (-not $monitorJson.continuous -or $monitorJson.scan_number -lt 2 -or
        $monitorJson.modules.name -notcontains 'Antivirus statique' -or
        $monitorJson.summary.deduplicated_alerts.category -notcontains 'SYSCALL:STUB') {
        throw 'Rapport consolide --monitor incomplet.'
    }

    $fileComparison = Join-Path $scratch 'compare-files.json'
    $compareRule = Join-Path $scratch 'compare-rules.txt'
    $amsiHash = (Get-FileHash -LiteralPath $overlaySample -Algorithm SHA256).Hash.ToLowerInvariant()
    Set-Content -LiteralPath $compareRule -Encoding ASCII -Value "sha256:$amsiHash compare-only"
    & $exe --compare $benign $overlaySample --rules $compareRule -m amsi -o $fileComparison
    if ($LASTEXITCODE -ne 0) { throw "Comparaison de fichiers en echec ($LASTEXITCODE)." }
    $fileComparisonJson = Get-Content -LiteralPath $fileComparison -Raw | ConvertFrom-Json
    if ($fileComparisonJson.mode -ne 'compare' -or
        $fileComparisonJson.right_only_detections.category -notcontains 'ANTIVIRUS:IOC_MATCH') {
        throw 'Rapport de comparaison de deux executables incoherent.'
    }

    $defaultReport = Join-Path $scratch 'default-modules.json'
    & $exe --scan $benign -o $defaultReport
    if ($LASTEXITCODE -ne 0) { throw "Scan par defaut en echec ($LASTEXITCODE)." }
    $defaultJson = Get-Content -LiteralPath $defaultReport -Raw | ConvertFrom-Json
    $expectedModules = @('Antivirus statique', 'Memory Scanner', 'NTDLL Integrity Checker',
        'ETW Monitor', 'AMSI Monitor', 'Thread Analyzer', 'Module Inspector',
        'Syscall Detector', 'Behavior Monitor', 'Anti-Debug Detector', 'Call Stack Inspector')
    $expectedModules += 'Sysmon Audit'
    foreach ($module in $expectedModules) {
        if ($defaultJson.modules.name -notcontains $module) {
            throw "Module par defaut non execute: $module"
        }
    }
    $falsePositiveCategories = @('MEMORY:SHELLCODE', 'THREAD:SUSPICIOUS',
        'SYSCALL:DIRECT', 'SYSCALL:STUB', 'STACK:UNBACKED', 'MODULE:STOMPING',
        'INTEGRITY:NTDLL_PATCH', 'INTEGRITY:ETW_PATCH', 'INTEGRITY:AMSI_PATCH',
        'ANTIVIRUS:AMSI_BYPASS_INDICATOR')
    foreach ($category in $falsePositiveCategories) {
        if ($defaultJson.summary.deduplicated_alerts.category -contains $category) {
            throw "Faux positif sur le binaire de controle: $category"
        }
    }
    if (($defaultJson.summary.deduplicated_alerts.observed -join ' ') -match
            'import "IsDebuggerPresent"') {
        throw 'IsDebuggerPresent detecte sans import PE correspondant.'
    }
    $targetSignatureFindings = @($defaultJson.summary.deduplicated_alerts | Where-Object {
        $_.observed -like "*$benign*" -and
        ($_.category -eq 'ANTIVIRUS:PE_ANOMALY' -or $_.category -eq 'MODULE:UNSIGNED')
    })
    if ($targetSignatureFindings.Count -ne 1 -or
        $targetSignatureFindings[0].evasion_penalty -ne 5) {
        throw 'Le fichier cible non signe a recu plusieurs penalites.'
    }

    $textReport = Join-Path $scratch 'file.txt'
    & $exe --scan $benign --rules $rule -m memory,amsi -o $textReport
    $textContent = Get-Content -LiteralPath $textReport -Raw
    if ($LASTEXITCODE -ne 0 -or $textContent -notmatch 'EVASION SCORE: 0%' -or
        ([regex]::Matches($textContent, [regex]::Escape($benign))).Count -ne 1 -or
        $textContent -notmatch 'Observation\s+:' -or
        $textContent -notmatch 'Occurrences\s+:') {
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
    $global:LASTEXITCODE = 0
} finally {
    if ($process) {
        if (-not $process.HasExited) { $process.Kill() }
        $process.Dispose()
    }
    if ($process2) {
        if (-not $process2.HasExited) { $process2.Kill() }
        $process2.Dispose()
    }
    if ($process3) {
        if (-not $process3.HasExited) { $process3.Kill() }
        $process3.Dispose()
    }
    Remove-Item -LiteralPath $scratch -Recurse -Force
}
