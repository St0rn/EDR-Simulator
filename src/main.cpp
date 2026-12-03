// =============================================================================
// CybersecurIT EDR Simulator
// Process inspection and defensive diagnostics by St0rn.

#if !defined(_M_X64) || defined(_M_ARM64EC)
#error EDR Simulator requires the MSVC x64 target. Use build.bat.
#endif

#include <windows.h>
#include <cerrno>
#include <charconv>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <signal.h>

#include "demo_process.hpp"
#include "edr_engine.hpp"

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
    printf("    \"%s\" --scan [options]\n\n", programName);

    struct HelpOption {
        const char* Syntax;
        const char* Description;
    };
    constexpr HelpOption options[] = {
        {"-h, --help", "Afficher cette aide"},
        {"--scan", "Lancer et analyser la cible de démonstration intégrée"},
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
           "    sysmon  Lecture du journal Sysmon existant, sur demande\n");

    EDR::PrintColored(EDR::Color::White, "\n  EXEMPLES\n");
    printf("    bin\\edr_sim.exe --scan -m memory -o demo.json\n"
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

int main(int argc, char* argv[]) {
    if (argc == 3 && std::strcmp(argv[1], "--demo-worker") == 0) {
        return EDR::DemoProcess::RunWorker(argv[2]);
    }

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
    bool demoMode = false;

    for (int i = 1; i < argc; i++) {
        std::string arg = argv[i];

        if (arg == "-h" || arg == "--help") {
            showHelp = true;
        } else if (arg == "--scan") {
            demoMode = true;
        } else if (arg == "-c" || arg == "--continuous") {
            config.ContinuousMode = true;
        } else if (arg == "-i" || arg == "--interval") {
            if (i + 1 == argc || !ParseInteger(argv[++i], config.ScanIntervalMs)) {
                EDR::PrintAlert("L’intervalle doit être un nombre entier de millisecondes.");
                return 1;
            }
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

    if (config.ScanIntervalMs < 100 || config.ScanIntervalMs > 3600000 || config.MaxScans < 0) {
        EDR::PrintAlert("Invalid interval (100..3600000 ms) or scan count");
        return 1;
    }

    if (demoMode && !target.empty()) {
        EDR::PrintAlert("Le mode --scan cible le processus de démonstration intégré.");
        return 1;
    }
    if (!demoMode && target.empty()) {
        EDR::PrintColored(EDR::Color::Red, "\n  [ERROR] No target specified\n\n");
        return 1;
    }

    EDR::PrintBanner();

    // Resolve target to PID
    DWORD targetPid = 0;
    std::string processName;

    EDR::DemoProcess demo;
    if (demoMode) {
        const DWORD error = demo.Start();
        if (error != ERROR_SUCCESS) {
            EDR::PrintColored(EDR::Color::Red,
                "\n  [ERREUR] Échec du démarrage de la démonstration (Win32 %lu)\n\n",
                error);
            return 1;
        }
        targetPid = demo.Id();
        processName = "EDR Simulator (demo)";
    } else {
        // Check if target is a PID (all digits)
        bool isPid = true;
        for (char c : target) {
            if (!std::isdigit(static_cast<unsigned char>(c))) { isPid = false; break; }
        }

        if (isPid) {
            errno = 0;
            const auto parsedPid = std::strtoul(target.c_str(), nullptr, 10);
            if (errno == ERANGE || parsedPid == 0 || parsedPid > MAXDWORD) {
                EDR::PrintAlert("Invalid PID");
                return 1;
            }
            targetPid = static_cast<DWORD>(parsedPid);
            // Get process name from PID
            HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if (hSnap != INVALID_HANDLE_VALUE) {
                PROCESSENTRY32W pe = {};
                pe.dwSize = sizeof(pe);
                if (Process32FirstW(hSnap, &pe)) {
                    do {
                        if (pe.th32ProcessID == targetPid) {
                            processName = EDR::ProcessNameToAnsi(pe.szExeFile);
                            break;
                        }
                    } while (Process32NextW(hSnap, &pe));
                }
                CloseHandle(hSnap);
            }
            if (processName.empty()) processName = target;
        } else {
            processName = target;
            targetPid = EDR::FindProcessByName(target);
        }

        if (targetPid == 0) {
            EDR::PrintColored(EDR::Color::Red,
                "\n  [ERROR] Process '%s' not found\n", target.c_str());
            EDR::PrintColored(EDR::Color::Yellow,
                "  [TIP] Make sure the process is running before scanning\n");
            EDR::PrintColored(EDR::Color::Yellow,
                "  [TIP] You can use either process name or PID\n\n");
            EDR::PrintInfo("Utilise --scan pour démarrer la cible de démonstration intégrée.");
            return 1;
        }
    }

    // Print configuration
    EDR::PrintSection("CONFIGURATION");
    char buf[256];
    snprintf(buf, sizeof(buf), "Target: %s (PID: %lu)", processName.c_str(), targetPid);
    EDR::PrintInfo(buf);
    snprintf(buf, sizeof(buf), "Mode: %s",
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
    if (config.ContinuousMode) {
        exitCode = engine.RunContinuous(targetPid, processName);
    } else {
        auto report = engine.RunScan(targetPid, processName);
        report.Print(config.Verbose);

        exitCode = report.Status == EDR::ScanStatus::Completed ? 0 : 1;
        if (config.ExportReport && !engine.ExportReport(report)) {
            exitCode = 2;
        }
    }

    g_pEngine = nullptr;
    return exitCode;
}
