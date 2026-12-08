// =============================================================================
// CybersecurIT EDR Simulator
// Process inspection and defensive diagnostics by St0rn.

#if !defined(_M_X64) || defined(_M_ARM64EC)
#error EDR Simulator requires the MSVC x64 target. Use build.bat.
#endif

#include <windows.h>
#include <algorithm>
#include <cerrno>
#include <charconv>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <utility>
#include <vector>
#include <signal.h>

#include "edr_engine.hpp"
#include "file_scanner.hpp"

// Global engine pointer for signal handling
static EDR::Engine* g_pEngine = nullptr;

void SignalHandler(int sig) {
    if (sig == SIGINT || sig == SIGBREAK) {
        printf("\n");
        EDR::PrintColored(EDR::Color::Yellow,
            "\n  [*] Received stop signal, finishing current scan...\n");
        if (g_pEngine) g_pEngine->Stop();
    }
}

void PrintUsage(const char* programName) {
    EDR::PrintBanner();
    EDR::PrintColored(EDR::Color::White, "  UTILISATION\n");
    printf("    \"%s\" <nom|PID> [options]\n", programName);
    printf("    \"%s\" --scan <executable> [options]\n\n", programName);
    printf("    \"%s\" --monitor <executable> [options]\n", programName);
    printf("    \"%s\" --compare <nom|PID-A> <nom|PID-B> [options]\n\n", programName);

    struct HelpOption {
        const char* Syntax;
        const char* Description;
    };
    constexpr HelpOption options[] = {
        {"-h, --help", "Afficher cette aide"},
        {"--scan <executable>", "Analyser le fichier puis l’exécuter et inspecter son processus"},
        {"--monitor <executable>", "Lancer puis surveiller l’exécutable jusqu’à sa fin"},
        {"--args <arguments>", "Arguments transmis à l’exécutable lancé"},
        {"--compare <A> <B>", "Comparer deux processus actifs ou deux exécutables"},
        {"--rules <fichier>", "Charger des règles locales sha256: ou hex:"},
        {"-c, --continuous", "Répéter le scan"},
        {"-i, --interval <ms>", "Pause entre les scans, 5000 ms par défaut"},
        {"-n, --max-scans <n>", "Nombre maximal de scans, 0 sans limite"},
        {"-m, --modules <liste>", "Choisir les modules, séparés par des virgules"},
        {"-o, --output <fichier>", "Exporter en TXT ou JSON selon l’extension"},
        {"-v, --verbose", "Afficher les diagnostics des modules"},
    };

    EDR::PrintColored(EDR::Color::White, "  OPTIONS\n");
    for (const auto& option : options) {
        EDR::PrintColored(EDR::Color::Cyan, "    %-27s", option.Syntax);
        printf("%s\n", option.Description);
    }

    EDR::PrintColored(EDR::Color::White, "\n  MODULES\n");
    printf("    memory, ntdll, etw, amsi, thread, module,\n"
           "    syscall, behavior, antidebug, callstack\n");
    printf("    all     Dix modules locaux, activés par défaut\n"
           "    sysmon  Activé par défaut avec --scan sans -m; sinon sur demande\n");

    EDR::PrintColored(EDR::Color::White, "\n  EXEMPLES\n");
    printf("    bin\\edr_sim.exe --scan C:\\tests\\exemple.exe -o rapport.json\n"
           "    bin\\edr_sim.exe --monitor C:\\tests\\exemple.exe --args \"--mode test\" -i 1000\n"
           "    bin\\edr_sim.exe --compare 1234 5678 -o comparaison.json\n"
           "    bin\\edr_sim.exe notepad.exe -m memory -o scan.json\n"
           "    bin\\edr_sim.exe notepad.exe -c -i 3000 -n 5 -o suivi.txt\n"
           "    bin\\edr_sim.exe notepad.exe -m all,sysmon -v -o audit.json\n");

    EDR::PrintColored(EDR::Color::White, "\n  CODES DE SORTIE\n");
    printf("    0  Exécution terminée\n"
           "    1  Entrée invalide ou scan indisponible\n"
           "    2  Écriture du rapport impossible\n\n");
}

static bool ParseInteger(const char* text, int& value) {
    const auto* end = text + std::strlen(text);
    const auto parsed = std::from_chars(text, end, value);
    return parsed.ec == std::errc{} && parsed.ptr == end;
}

static bool ResolveProcessTarget(const std::string& target, DWORD& targetPid,
                                 std::string& processName) {
    bool isPid = !target.empty();
    for (char c : target) {
        if (!std::isdigit(static_cast<unsigned char>(c))) { isPid = false; break; }
    }
    if (isPid) {
        errno = 0;
        const auto parsedPid = std::strtoul(target.c_str(), nullptr, 10);
        if (errno == ERANGE || parsedPid == 0 || parsedPid > MAXDWORD) return false;
        targetPid = static_cast<DWORD>(parsedPid);
        HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snapshot != INVALID_HANDLE_VALUE) {
            PROCESSENTRY32W process = {};
            process.dwSize = sizeof(process);
            if (Process32FirstW(snapshot, &process)) {
                do {
                    if (process.th32ProcessID == targetPid) {
                        processName = EDR::ProcessNameToAnsi(process.szExeFile);
                        break;
                    }
                } while (Process32NextW(snapshot, &process));
            }
            CloseHandle(snapshot);
        }
        if (processName.empty()) processName = target;
        return true;
    }
    processName = target;
    targetPid = EDR::FindProcessByName(target);
    return targetPid != 0;
}

static EDR::ModuleResult MonitorAmsiDuringStartup(HANDLE process, int windowMs) {
    EDR::ModuleResult combined("AMSI Monitor");
    const auto started = std::chrono::steady_clock::now();
    bool amsiLoaded = false;
    while (WaitForSingleObject(process, 0) == WAIT_TIMEOUT) {
        EDR::AmsiMonitor monitor;
        auto sample = monitor.Check(process);
        if (sample.ChecksRun > 1) amsiLoaded = true;
        combined.ChecksRun += sample.ChecksRun;
        combined.ScanTimeMs += sample.ScanTimeMs;
        combined.Alerts.insert(combined.Alerts.end(),
            sample.Alerts.begin(), sample.Alerts.end());
        for (const auto& diagnostic : sample.Diagnostics) {
            if (std::find(combined.Diagnostics.begin(), combined.Diagnostics.end(), diagnostic) ==
                    combined.Diagnostics.end()) {
                combined.Diagnostics.push_back(diagnostic);
            }
        }
        if (!combined.Alerts.empty()) break;
        const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - started).count();
        if (elapsed >= windowMs) break;
        Sleep(2);
    }
    combined.DetectionsFound = static_cast<int>(combined.Alerts.size());
    if (combined.ChecksRun > 0 && combined.Alerts.empty()) {
        combined.Diagnostics.push_back(amsiLoaded
            ? "amsi.dll observe sans patch pendant la fenetre de demarrage."
            : "amsi.dll non observe pendant la fenetre de demarrage.");
    }
    if (combined.ChecksRun > 0) {
        combined.Diagnostics.push_back(
            "Surveillance AMSI de demarrage executee pendant la reprise du processus.");
    }
    return combined;
}

static void MergeModuleResult(EDR::ScanReport& report, const EDR::ModuleResult& source) {
    const auto found = std::find_if(report.ModuleResults.begin(), report.ModuleResults.end(),
        [&source](const EDR::ModuleResult& module) {
            return module.ModuleName == source.ModuleName;
        });
    if (found == report.ModuleResults.end()) {
        report.ModuleResults.push_back(source);
        return;
    }
    found->ChecksRun += source.ChecksRun;
    found->DetectionsFound += source.DetectionsFound;
    found->ScanTimeMs += source.ScanTimeMs;
    found->Alerts.insert(found->Alerts.end(), source.Alerts.begin(), source.Alerts.end());
    for (const auto& diagnostic : source.Diagnostics) {
        if (std::find(found->Diagnostics.begin(), found->Diagnostics.end(), diagnostic) ==
                found->Diagnostics.end()) {
            found->Diagnostics.push_back(diagnostic);
        }
    }
}

static EDR::ScanReport MergeDynamicScans(EDR::ScanReport baseline,
                                         const EDR::ScanReport& runtime) {
    for (const auto& module : runtime.ModuleResults) MergeModuleResult(baseline, module);
    baseline.ScanEnd = (std::max)(baseline.ScanEnd, runtime.ScanEnd);
    baseline.ScanNumber = 1;
    baseline.Continuous = false;
    if (baseline.Status == EDR::ScanStatus::Completed ||
        runtime.Status == EDR::ScanStatus::Completed) {
        baseline.Status = EDR::ScanStatus::Completed;
        baseline.Win32Error = ERROR_SUCCESS;
    } else {
        baseline.Status = runtime.Status;
        baseline.Win32Error = runtime.Win32Error;
    }
    return baseline;
}

static void SuppressDuplicateTargetSignature(EDR::ScanReport& report,
                                             const EDR::ModuleResult& staticResult,
                                             const std::string& targetPath) {
    bool unsignedTarget = false, untrustedTarget = false;
    for (const auto& alert : staticResult.Alerts) {
        unsignedTarget = unsignedTarget ||
            (alert.Category == EDR::DetectionCategory::FILE_PE_ANOMALY &&
             alert.Level == EDR::Severity::LOW);
        untrustedTarget = untrustedTarget ||
            alert.Category == EDR::DetectionCategory::FILE_SIGNATURE_UNTRUSTED;
    }
    if (!unsignedTarget && !untrustedTarget) return;

    const auto target = EDR::Lower(targetPath);
    for (auto& module : report.ModuleResults) {
        if (module.ModuleName != "Module Inspector") continue;
        const auto before = module.Alerts.size();
        module.Alerts.erase(std::remove_if(module.Alerts.begin(), module.Alerts.end(),
            [&](const EDR::Alert& alert) {
                const bool duplicateVerdict =
                    (unsignedTarget && alert.Category == EDR::DetectionCategory::MODULE_UNSIGNED) ||
                    (untrustedTarget && alert.Category ==
                        EDR::DetectionCategory::MODULE_SIGNATURE_UNTRUSTED);
                return duplicateVerdict &&
                    EDR::Lower(alert.Details).find(target) != std::string::npos;
            }), module.Alerts.end());
        if (module.Alerts.size() != before) {
            module.DetectionsFound = static_cast<int>(module.Alerts.size());
            module.Diagnostics.push_back(
                "Verdict de signature du module principal deduplique avec l'analyse statique.");
        }
    }
}

static bool IsExecutableFileTarget(const std::string& value) {
    const DWORD attributes = GetFileAttributesA(value.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES &&
        (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

static std::string AbsolutePath(const std::string& value) {
    char path[32768] = {};
    const DWORD length = GetFullPathNameA(value.c_str(), static_cast<DWORD>(sizeof(path)),
        path, nullptr);
    return length > 0 && length < sizeof(path) ? std::string(path) : value;
}

static EDR::ScanReport RunExecutableTarget(const std::string& inputPath,
                                           const EDR::EngineConfig& config) {
    const std::string path = AbsolutePath(inputPath);
    DWORD fileError = ERROR_SUCCESS;
    EDR::FileScanner scanner;
    auto staticResult = scanner.Scan(path, config.RulesPath, fileError);

    EDR::ScanReport unavailable;
    unavailable.TargetProcess = path;
    unavailable.ScanStart = unavailable.ScanEnd = time(nullptr);
    unavailable.ScanNumber = 1;
    unavailable.Win32Error = fileError;
    unavailable.ModuleResults.push_back(staticResult);
    if (staticResult.ChecksRun == 0) {
        unavailable.Status = EDR::ScanStatus::NoChecks;
        return unavailable;
    }

    STARTUPINFOA startup = {};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process = {};
    const std::string commandText = "\"" + path + "\"";
    std::vector<char> command(commandText.begin(), commandText.end());
    command.push_back('\0');
    const auto separator = path.find_last_of("\\/");
    const std::string workingDirectory = separator == std::string::npos ?
        std::string() : path.substr(0, separator);
    if (!CreateProcessA(path.c_str(), command.data(), nullptr, nullptr, FALSE,
            CREATE_SUSPENDED | CREATE_NO_WINDOW, nullptr,
            workingDirectory.empty() ? nullptr : workingDirectory.c_str(),
            &startup, &process)) {
        unavailable.Status = EDR::ScanStatus::OpenFailed;
        unavailable.Win32Error = GetLastError();
        unavailable.ModuleResults.front().Diagnostics.push_back(
            "Execution dynamique impossible (Win32 " +
            std::to_string(unavailable.Win32Error) + ").");
        return unavailable;
    }

    EDR::Engine engine(config);
    auto baseline = engine.RunScan(process.dwProcessId, path);
    ResumeThread(process.hThread);
    EDR::ModuleResult startupAmsi;
    if (config.EnableAmsiMonitor) {
        startupAmsi = MonitorAmsiDuringStartup(process.hProcess, 1000);
    }
    auto runtime = engine.RunScan(process.dwProcessId, path);
    auto report = MergeDynamicScans(std::move(baseline), runtime);
    if (startupAmsi.ChecksRun > 0) MergeModuleResult(report, startupAmsi);
    if (runtime.Status == EDR::ScanStatus::TargetExited) {
        staticResult.Diagnostics.push_back(
            "Le processus s’est termine apres la surveillance de demarrage; "
            "la passe suspendue garantit l’execution des modules selectionnes.");
    }
    SuppressDuplicateTargetSignature(report, staticResult, path);
    report.ModuleResults.insert(report.ModuleResults.begin(), staticResult);

    if (WaitForSingleObject(process.hProcess, 0) == WAIT_TIMEOUT) {
        TerminateProcess(process.hProcess, 0);
        WaitForSingleObject(process.hProcess, 2000);
    }
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    return report;
}

int main(int argc, char* argv[]) {
    // Enable UTF-8 output
    SetConsoleOutputCP(CP_UTF8);

    if (argc < 2) {
        PrintUsage(argv[0]);
        return 1;
    }

    // Parse arguments
    std::string target;
    EDR::EngineConfig config;
    bool showHelp = false;
    bool fileMode = false;
    bool monitorMode = false;
    bool compareMode = false;
    bool modulesSpecified = false;
    bool intervalSpecified = false;
    bool compareFiles = false;
    std::string compareLeft, compareRight;
    std::string launchArguments;

    for (int i = 1; i < argc; i++) {
        std::string arg = argv[i];

        if (arg == "-h" || arg == "--help") {
            showHelp = true;
        } else if (arg == "--scan") {
            if (i + 1 == argc || argv[i + 1][0] == '-') {
                EDR::PrintAlert("Indique le chemin de l’exécutable après --scan.");
                return 1;
            }
            fileMode = true;
            target = argv[++i];
        } else if (arg == "--monitor") {
            if (i + 1 == argc || argv[i + 1][0] == '-') {
                EDR::PrintAlert("Indique le chemin de l’exécutable après --monitor.");
                return 1;
            }
            fileMode = true;
            monitorMode = true;
            config.ContinuousMode = true;
            target = argv[++i];
        } else if (arg == "--args") {
            if (i + 1 == argc) {
                EDR::PrintAlert("Indique les arguments de la cible après --args.");
                return 1;
            }
            launchArguments = argv[++i];
        } else if (arg == "--compare") {
            if (i + 2 >= argc || argv[i + 1][0] == '-' || argv[i + 2][0] == '-') {
                EDR::PrintAlert("Indique deux noms ou PID après --compare.");
                return 1;
            }
            compareMode = true;
            compareLeft = argv[++i];
            compareRight = argv[++i];
        } else if (arg == "--rules") {
            if (i + 1 == argc || argv[i + 1][0] == '\0') {
                EDR::PrintAlert("Indique le fichier de règles locales après --rules.");
                return 1;
            }
            config.RulesPath = argv[++i];
        } else if (arg == "-c" || arg == "--continuous") {
            config.ContinuousMode = true;
        } else if (arg == "-i" || arg == "--interval") {
            if (i + 1 == argc || !ParseInteger(argv[++i], config.ScanIntervalMs)) {
                EDR::PrintAlert("L’intervalle doit être un nombre entier de millisecondes.");
                return 1;
            }
            intervalSpecified = true;
        } else if (arg == "-n" || arg == "--max-scans") {
            if (i + 1 == argc || !ParseInteger(argv[++i], config.MaxScans)) {
                EDR::PrintAlert("Le nombre maximal de scans doit être un entier.");
                return 1;
            }
        } else if (arg == "-m" || arg == "--modules") {
            if (i + 1 == argc || !config.SetModulesFromString(argv[++i])) {
                EDR::PrintAlert("Liste de modules invalide. Consulte l’aide avec -h.");
                return 1;
            }
            modulesSpecified = true;
        } else if (arg == "-o" || arg == "--output") {
            if (i + 1 == argc || argv[i + 1][0] == '\0') {
                EDR::PrintAlert("Indique le chemin du rapport après -o.");
                return 1;
            }
            config.ExportReport = true;
            config.ReportPath = argv[++i];
        } else if (arg == "-v" || arg == "--verbose") {
            config.Verbose = true;
        } else if (!arg.empty() && arg[0] != '-' && target.empty()) {
            target = arg;
        } else {
            EDR::PrintAlert("Argument inattendu. Consulte l’aide avec -h.");
            return 1;
        }
    }

    if (showHelp) {
        PrintUsage(argv[0]);
        return 0;
    }

    if (monitorMode && !intervalSpecified) config.ScanIntervalMs = 1000;

    if (config.ScanIntervalMs < 100 || config.ScanIntervalMs > 3600000 || config.MaxScans < 0) {
        EDR::PrintAlert("Invalid interval (100..3600000 ms) or scan count");
        return 1;
    }

    if (compareMode) {
        const bool leftFile = IsExecutableFileTarget(compareLeft);
        const bool rightFile = IsExecutableFileTarget(compareRight);
        if (leftFile != rightFile) {
            EDR::PrintAlert("--compare attend soit deux fichiers, soit deux noms/PID actifs.");
            return 1;
        }
        compareFiles = leftFile && rightFile;
    }
    if (fileMode && config.ContinuousMode && !monitorMode) {
        EDR::PrintAlert("--scan exécute un scan unique; --continuous cible un PID ou un nom actif.");
        return 1;
    }
    if (!fileMode && !launchArguments.empty()) {
        EDR::PrintAlert("--args s’utilise uniquement avec --scan ou --monitor.");
        return 1;
    }
    if (compareMode && (fileMode || config.ContinuousMode || !target.empty())) {
        EDR::PrintAlert("--compare est incompatible avec --scan, --continuous et une cible positionnelle.");
        return 1;
    }
    if (!fileMode && !compareMode && target.empty()) {
        EDR::PrintColored(EDR::Color::Red, "\n  [ERROR] No target specified\n\n");
        return 1;
    }
    if ((fileMode || compareFiles) && !modulesSpecified) {
        config.EnableSysmonAudit = true;
    }

    EDR::PrintBanner();

    if (compareMode) {
        EDR::ComparisonReport comparison;
        if (compareFiles) {
            comparison.Left = RunExecutableTarget(compareLeft, config);
            comparison.Right = RunExecutableTarget(compareRight, config);
        } else {
            DWORD leftPid = 0, rightPid = 0;
            std::string leftName, rightName;
            if (!ResolveProcessTarget(compareLeft, leftPid, leftName) ||
                !ResolveProcessTarget(compareRight, rightPid, rightName)) {
                EDR::PrintAlert("Une des deux cibles de comparaison est introuvable ou invalide.");
                return 1;
            }
            EDR::Engine engine(config);
            comparison.Left = engine.RunScan(leftPid, leftName);
            comparison.Right = engine.RunScan(rightPid, rightName);
        }
        comparison.Left.Print(config.Verbose);
        comparison.Right.Print(config.Verbose);
        comparison.Print();
        int exitCode = comparison.Left.Status == EDR::ScanStatus::Completed &&
            comparison.Right.Status == EDR::ScanStatus::Completed ? 0 : 1;
        if (config.ExportReport) {
            if (!comparison.Export(config.ReportPath)) {
                EDR::PrintAlert("Impossible d’écrire le rapport de comparaison.");
                exitCode = 2;
            } else {
                EDR::PrintOK(("Rapport de comparaison exporté: " + config.ReportPath).c_str());
            }
        }
        return exitCode;
    }

    // Resolve target to PID
    DWORD targetPid = 0;
    std::string processName;

    PROCESS_INFORMATION launched = {};
    EDR::ModuleResult staticResult;
    EDR::ModuleResult startupAmsi;
    if (fileMode) {
        char absolutePath[32768] = {};
        const DWORD absoluteLength = GetFullPathNameA(target.c_str(),
            static_cast<DWORD>(sizeof(absolutePath)), absolutePath, nullptr);
        if (absoluteLength > 0 && absoluteLength < sizeof(absolutePath)) target = absolutePath;
        DWORD fileError = ERROR_SUCCESS;
        EDR::FileScanner scanner;
        staticResult = scanner.Scan(target, config.RulesPath, fileError);
        if (staticResult.ChecksRun == 0) {
            EDR::ScanReport unavailable;
            unavailable.TargetProcess = target;
            unavailable.ScanStart = unavailable.ScanEnd = time(nullptr);
            unavailable.ScanNumber = 1;
            unavailable.Status = EDR::ScanStatus::NoChecks;
            unavailable.Win32Error = fileError;
            unavailable.ModuleResults.push_back(staticResult);
            unavailable.Print(config.Verbose);
            int code = 1;
            if (config.ExportReport) {
                EDR::Engine exporter(config);
                if (!exporter.ExportReport(unavailable)) code = 2;
            }
            return code;
        }

        STARTUPINFOA startup = {};
        startup.cb = sizeof(startup);
        const std::string commandText = "\"" + target + "\"" +
            (launchArguments.empty() ? std::string() : " " + launchArguments);
        std::vector<char> command(commandText.begin(), commandText.end());
        command.push_back('\0');
        const auto separator = target.find_last_of("\\/");
        const std::string workingDirectory = separator == std::string::npos ?
            std::string() : target.substr(0, separator);
        if (!CreateProcessA(target.c_str(), command.data(), nullptr, nullptr, FALSE,
                CREATE_SUSPENDED | CREATE_NO_WINDOW, nullptr,
                workingDirectory.empty() ? nullptr : workingDirectory.c_str(),
                &startup, &launched)) {
            const DWORD error = GetLastError();
            staticResult.Diagnostics.push_back("Execution dynamique impossible (Win32 " +
                std::to_string(error) + ").");
            EDR::ScanReport unavailable;
            unavailable.TargetProcess = target;
            unavailable.ScanStart = unavailable.ScanEnd = time(nullptr);
            unavailable.ScanNumber = 1;
            unavailable.Status = EDR::ScanStatus::OpenFailed;
            unavailable.Win32Error = error;
            unavailable.ModuleResults.push_back(staticResult);
            unavailable.Print(config.Verbose);
            int code = 1;
            if (config.ExportReport) {
                EDR::Engine exporter(config);
                if (!exporter.ExportReport(unavailable)) code = 2;
            }
            return code;
        }
        targetPid = launched.dwProcessId;
        processName = target;
    } else {
        if (!ResolveProcessTarget(target, targetPid, processName)) {
            EDR::PrintColored(EDR::Color::Red,
                "\n  [ERROR] Process '%s' not found\n", target.c_str());
            EDR::PrintColored(EDR::Color::Yellow,
                "  [TIP] Make sure the process is running before scanning\n");
            EDR::PrintColored(EDR::Color::Yellow,
                "  [TIP] You can use either process name or PID\n\n");
            return 1;
        }
    }

    // Print configuration
    EDR::PrintSection("CONFIGURATION");
    char buf[256];
    snprintf(buf, sizeof(buf), "Target: %s (PID: %lu)", processName.c_str(), targetPid);
    EDR::PrintInfo(buf);
    snprintf(buf, sizeof(buf), "Mode: %s",
        monitorMode ? "Executable Real-Time Monitoring" :
        config.ContinuousMode ? "Continuous Monitoring" : "Single Scan");
    EDR::PrintInfo(buf);

    if (config.ContinuousMode) {
        snprintf(buf, sizeof(buf), "Interval: %dms", config.ScanIntervalMs);
        EDR::PrintInfo(buf);
    }

    // List enabled modules
    printf("\n");
    EDR::PrintSubSection("Enabled Detection Modules:");
    if (config.EnableMemoryScanner)     EDR::PrintOK("Memory Scanner");
    if (config.EnableNtdllChecker)      EDR::PrintOK("NTDLL Integrity Checker");
    if (config.EnableEtwMonitor)        EDR::PrintOK("ETW Monitor");
    if (config.EnableAmsiMonitor)       EDR::PrintOK("AMSI Monitor");
    if (config.EnableThreadAnalyzer)    EDR::PrintOK("Thread Analyzer");
    if (config.EnableModuleInspector)   EDR::PrintOK("Module Inspector");
    if (config.EnableSyscallDetector)   EDR::PrintOK("Syscall Detector");
    if (config.EnableBehaviorMonitor)   EDR::PrintOK("Behavior Monitor");
    if (config.EnableAntiDebugDetector) EDR::PrintOK("Anti-Debug Detector");
    if (config.EnableCallStackInspector) EDR::PrintOK("Call Stack Inspector");
    if (config.EnableSysmonAudit) EDR::PrintOK("Sysmon Audit");

    // Create engine
    EDR::Engine engine(config);
    g_pEngine = &engine;

    // Register signal handler
    signal(SIGINT, SignalHandler);
    signal(SIGBREAK, SignalHandler);

    int exitCode;
    if (monitorMode) {
        // Establish a complete pre-execution baseline while the main thread is
        // suspended, then keep every subsequent observation in one session.
        auto baseline = engine.RunScan(targetPid, processName);
        SuppressDuplicateTargetSignature(baseline, staticResult, target);
        baseline.ModuleResults.insert(baseline.ModuleResults.begin(), staticResult);
        if (!engine.GetTelemetry().Reports.empty()) {
            engine.GetTelemetry().Reports.back() = baseline;
        }
        ResumeThread(launched.hThread);
        if (config.EnableAmsiMonitor) {
            startupAmsi = MonitorAmsiDuringStartup(launched.hProcess, 1000);
            if (startupAmsi.ChecksRun > 0 && !engine.GetTelemetry().Reports.empty()) {
                MergeModuleResult(engine.GetTelemetry().Reports.back(), startupAmsi);
            }
        }
        exitCode = engine.RunContinuous(targetPid, processName);
    } else if (config.ContinuousMode) {
        exitCode = engine.RunContinuous(targetPid, processName);
    } else {
        EDR::ScanReport report;
        if (fileMode) {
            // Guarantee one pass of every enabled module before user code can exit.
            auto baseline = engine.RunScan(targetPid, processName);
            ResumeThread(launched.hThread);
            if (config.EnableAmsiMonitor) {
                startupAmsi = MonitorAmsiDuringStartup(launched.hProcess, 1000);
            }
            auto runtime = engine.RunScan(targetPid, processName);
            report = MergeDynamicScans(std::move(baseline), runtime);
            if (startupAmsi.ChecksRun > 0) MergeModuleResult(report, startupAmsi);
            if (runtime.Status == EDR::ScanStatus::TargetExited) {
                staticResult.Diagnostics.push_back(
                    "Le processus s’est termine apres la surveillance de demarrage; "
                    "la passe suspendue garantit l’execution des modules selectionnes.");
            }
            SuppressDuplicateTargetSignature(report, staticResult, target);
            report.ModuleResults.insert(report.ModuleResults.begin(), staticResult);
        } else {
            report = engine.RunScan(targetPid, processName);
        }
        report.Print(config.Verbose);

        exitCode = report.Status == EDR::ScanStatus::Completed ? 0 : 1;
        if (config.ExportReport && !engine.ExportReport(report)) {
            exitCode = 2;
        }
    }

    if (launched.hProcess) {
        if (WaitForSingleObject(launched.hProcess, 0) == WAIT_TIMEOUT) {
            TerminateProcess(launched.hProcess, 0);
            WaitForSingleObject(launched.hProcess, 2000);
        }
        CloseHandle(launched.hThread);
        CloseHandle(launched.hProcess);
    }

    g_pEngine = nullptr;
    return exitCode;
}
