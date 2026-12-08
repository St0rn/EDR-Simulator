#pragma once
// =============================================================================
// EDR Simulator - Main Engine
// =============================================================================
// Orchestrates all detection modules, manages scanning lifecycle,
// and produces consolidated reports. Supports single-scan and continuous
// monitoring modes.
// =============================================================================

#ifndef EDR_ENGINE_HPP
#define EDR_ENGINE_HPP

#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <string>
#include <vector>
#include <chrono>
#include <algorithm>
#include <atomic>
#include <cctype>
#include <iterator>
#include <memory>
#include <sstream>
#include <utility>

#include "colors.hpp"
#include "telemetry.hpp"
#include "detections.hpp"
#include "sysmon_audit.hpp"

namespace EDR {

// Engine configuration
struct EngineConfig {
    bool EnableMemoryScanner;
    bool EnableNtdllChecker;
    bool EnableEtwMonitor;
    bool EnableAmsiMonitor;
    bool EnableThreadAnalyzer;
    bool EnableModuleInspector;
    bool EnableSyscallDetector;
    bool EnableBehaviorMonitor;
    bool EnableAntiDebugDetector;
    bool EnableCallStackInspector;
    bool EnableSysmonAudit;

    bool ContinuousMode;
    int  ScanIntervalMs;
    int  MaxScans;
    bool ExportReport;
    std::string ReportPath;
    bool Verbose;
    std::string RulesPath;

    EngineConfig() :
        EnableMemoryScanner(true),
        EnableNtdllChecker(true),
        EnableEtwMonitor(true),
        EnableAmsiMonitor(true),
        EnableThreadAnalyzer(true),
        EnableModuleInspector(true),
        EnableSyscallDetector(true),
        EnableBehaviorMonitor(true),
        EnableAntiDebugDetector(true),
        EnableCallStackInspector(true),
        EnableSysmonAudit(false),
        ContinuousMode(false),
        ScanIntervalMs(5000),
        MaxScans(0),
        ExportReport(false),
        ReportPath("edr_report.txt"),
        Verbose(false)
    {}

    bool SetModulesFromString(const std::string& modules) {
        struct ModuleOption {
            const char* Name;
            bool EngineConfig::*Enabled;
        };
        static constexpr ModuleOption options[] = {
            {"memory", &EngineConfig::EnableMemoryScanner},
            {"ntdll", &EngineConfig::EnableNtdllChecker},
            {"etw", &EngineConfig::EnableEtwMonitor},
            {"amsi", &EngineConfig::EnableAmsiMonitor},
            {"thread", &EngineConfig::EnableThreadAnalyzer},
            {"module", &EngineConfig::EnableModuleInspector},
            {"syscall", &EngineConfig::EnableSyscallDetector},
            {"behavior", &EngineConfig::EnableBehaviorMonitor},
            {"antidebug", &EngineConfig::EnableAntiDebugDetector},
            {"callstack", &EngineConfig::EnableCallStackInspector},
            {"sysmon", &EngineConfig::EnableSysmonAudit},
        };
        if (modules.empty() || modules.back() == ',') return false;

        EngineConfig selected = *this;
        for (const auto& option : options) selected.*option.Enabled = false;

        std::istringstream tokens(modules);
        std::string token;
        while (std::getline(tokens, token, ',')) {
            if (token == "all") {
                for (const auto& option : options) {
                    if (option.Enabled != &EngineConfig::EnableSysmonAudit) {
                        selected.*option.Enabled = true;
                    }
                }
                continue;
            }
            const auto* match = std::find_if(std::begin(options), std::end(options),
                [&token](const ModuleOption& option) { return token == option.Name; });
            if (match == std::end(options)) return false;
            selected.*match->Enabled = true;
        }
        *this = std::move(selected);
        return true;
    }
};

// Find process by name, return PID (0 if not found)
inline DWORD FindProcessByName(const std::string& name) {
    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnap == INVALID_HANDLE_VALUE) return 0;

    PROCESSENTRY32W pe = {};
    pe.dwSize = sizeof(pe);
    DWORD pid = 0;

    // Convert search name to lowercase for comparison
    std::string searchName = name;
    for (auto& c : searchName) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }

    if (Process32FirstW(hSnap, &pe)) {
        do {
            auto procName = ProcessNameToAnsi(pe.szExeFile);
            for (auto& c : procName) {
                c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            }

            if (procName == searchName || procName.find(searchName) != std::string::npos) {
                pid = pe.th32ProcessID;
                break;
            }
        } while (Process32NextW(hSnap, &pe));
    }
    CloseHandle(hSnap);
    return pid;
}

// Main EDR Engine
class Engine {
public:
    Engine(const EngineConfig& config) : m_config(config), m_running(false) {}

    // Run single scan
    ScanReport RunScan(DWORD pid, const std::string& processName) {
        auto process = OpenTarget(pid);
        const DWORD openError = process ? ERROR_SUCCESS : GetLastError();
        return ScanTarget(process.get(), pid, processName, openError);
    }

    int RunContinuous(DWORD pid, const std::string& processName) {
        auto process = OpenTarget(pid);
        const DWORD openError = process ? ERROR_SUCCESS : GetLastError();
        m_running = true;

        PrintColored(Color::Yellow,
            "\n  [*] Starting continuous monitoring (interval: %dms)\n",
            m_config.ScanIntervalMs);
        PrintColored(Color::Yellow, "  [*] Press Ctrl+C to stop\n\n");

        int exitCode = 0;
        bool completedScan = !m_telemetry.Reports.empty();
        int monitoringScans = 0;
        while (m_running) {
            auto report = ScanTarget(process.get(), pid, processName, openError);
            report.Print(m_config.Verbose);
            if (report.Status != ScanStatus::Completed) {
                exitCode = report.Status == ScanStatus::TargetExited && completedScan ? 0 : 1;
                break;
            }
            completedScan = true;
            ++monitoringScans;

            // A --monitor pre-execution baseline may already exist in telemetry.
            // MaxScans limits runtime samples, not that suspended baseline.
            if (m_config.MaxScans > 0 && monitoringScans >= m_config.MaxScans) {
                PrintColored(Color::Yellow,
                    "\n  [*] Maximum scan count (%d) reached\n", m_config.MaxScans);
                break;
            }

            // Wait on the same process, including when it terminates between scans.
            for (int remaining = m_config.ScanIntervalMs; remaining > 0 && m_running;) {
                const int delay = (std::min)(remaining, 100);
                if (WaitForSingleObject(process.get(), static_cast<DWORD>(delay)) != WAIT_TIMEOUT) {
                    break;
                }
                remaining -= delay;
            }
        }

        m_running = false;
        m_telemetry.PrintTrend();
        if (!m_telemetry.Reports.empty()) {
            PrintColored(Color::White, "\n  [*] Bilan consolide de la session\n");
            m_telemetry.ConsolidatedReport().Print(m_config.Verbose);
        }
        if (m_config.ExportReport && !m_telemetry.Reports.empty() &&
            !ExportReport(m_telemetry.ConsolidatedReport())) {
            return 2;
        }
        return exitCode;
    }

    bool ExportReport(const ScanReport& report) const {
        if (!report.Export(m_config.ReportPath)) {
            PrintColored(Color::Red, "\n  [ERROR] Cannot write report: %s\n",
                m_config.ReportPath.c_str());
            return false;
        }
        PrintColored(Color::Green, "\n  [OK] Report exported to: %s\n",
            m_config.ReportPath.c_str());
        return true;
    }

    void Stop() { m_running = false; }

    TelemetryCollector& GetTelemetry() { return m_telemetry; }

private:
    using ProcessHandle = std::unique_ptr<void, decltype(&CloseHandle)>;

    static ProcessHandle OpenTarget(DWORD pid) {
        return ProcessHandle(OpenProcess(
            PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | SYNCHRONIZE,
            FALSE, pid), &CloseHandle);
    }

    static bool TargetIsRunning(HANDLE process, ScanReport& report) {
        const DWORD waitResult = WaitForSingleObject(process, 0);
        if (waitResult == WAIT_TIMEOUT) return true;
        if (waitResult == WAIT_OBJECT_0) {
            report.Status = ScanStatus::TargetExited;
        } else {
            report.Win32Error = GetLastError();
            report.Status = ScanStatus::ProcessWaitFailed;
        }
        return false;
    }

    ScanReport FinishScan(ScanReport report) {
        report.ScanEnd = time(nullptr);
        m_telemetry.AddReport(report);
        return report;
    }

    ScanReport ScanTarget(HANDLE hProcess, DWORD pid, const std::string& processName,
                          DWORD openError) {
        ScanReport report;
        report.TargetPID = pid;
        report.TargetProcess = processName;
        report.ScanStart = time(nullptr);
        report.ScanNumber = m_telemetry.ScanCount + 1;
        report.Continuous = m_config.ContinuousMode;

        if (!hProcess) {
            report.Status = ScanStatus::OpenFailed;
            report.Win32Error = openError;
            return FinishScan(std::move(report));
        }
        if (!TargetIsRunning(hProcess, report)) {
            return FinishScan(std::move(report));
        }

        PrintSection("SCANNING TARGET");
        char buf[256];
        snprintf(buf, sizeof(buf), "Process: %s (PID: %lu)", processName.c_str(), pid);
        PrintInfo(buf);
        printf("\n");

        int moduleIdx = 0;
        int totalModules = CountEnabledModules();

        // Run detection modules
        if (m_config.EnableMemoryScanner) {
            PrintProgressBar("Scanning...", ++moduleIdx, totalModules);
            MemoryScanner scanner;
            auto result = scanner.Scan(hProcess, pid);
            report.ModuleResults.push_back(result);
        }

        if (m_config.EnableNtdllChecker) {
            PrintProgressBar("Scanning...", ++moduleIdx, totalModules);
            NtdllIntegrityChecker checker;
            auto result = checker.Check(hProcess);
            report.ModuleResults.push_back(result);
        }

        if (m_config.EnableEtwMonitor) {
            PrintProgressBar("Scanning...", ++moduleIdx, totalModules);
            EtwMonitor monitor;
            auto result = monitor.Check(hProcess);
            report.ModuleResults.push_back(result);
        }

        if (m_config.EnableAmsiMonitor) {
            PrintProgressBar("Scanning...", ++moduleIdx, totalModules);
            AmsiMonitor monitor;
            auto result = monitor.Check(hProcess);
            report.ModuleResults.push_back(result);
        }

        if (m_config.EnableThreadAnalyzer) {
            PrintProgressBar("Scanning...", ++moduleIdx, totalModules);
            ThreadAnalyzer analyzer;
            auto result = analyzer.Analyze(hProcess, pid);
            report.ModuleResults.push_back(result);
        }

        if (m_config.EnableModuleInspector) {
            PrintProgressBar("Scanning...", ++moduleIdx, totalModules);
            ModuleInspector inspector;
            auto result = inspector.Inspect(hProcess);
            report.ModuleResults.push_back(result);
        }

        if (m_config.EnableSyscallDetector) {
            PrintProgressBar("Scanning...", ++moduleIdx, totalModules);
            SyscallDetector detector;
            auto result = detector.Detect(hProcess);
            report.ModuleResults.push_back(result);
        }

        if (m_config.EnableBehaviorMonitor) {
            PrintProgressBar("Scanning...", ++moduleIdx, totalModules);
            BehaviorMonitor monitor;
            auto result = monitor.Monitor(hProcess, pid);
            report.ModuleResults.push_back(result);
        }

        if (m_config.EnableAntiDebugDetector) {
            PrintProgressBar("Scanning...", ++moduleIdx, totalModules);
            AntiDebugDetector detector;
            auto result = detector.Detect(hProcess, pid);
            report.ModuleResults.push_back(result);
        }

        if (m_config.EnableCallStackInspector) {
            PrintProgressBar("Scanning...", ++moduleIdx, totalModules);
            CallStackInspector inspector;
            auto result = inspector.Inspect(hProcess, pid);
            report.ModuleResults.push_back(result);
        }

        if (m_config.EnableSysmonAudit) {
            PrintProgressBar("Scanning...", ++moduleIdx, totalModules);
            SysmonAudit audit;
            report.ModuleResults.push_back(audit.Check(hProcess, pid));
        }

        if (TargetIsRunning(hProcess, report) && report.TotalChecks() == 0) {
            report.Status = ScanStatus::NoChecks;
        }
        return FinishScan(std::move(report));
    }

    int CountEnabledModules() {
        int count = 0;
        if (m_config.EnableMemoryScanner) count++;
        if (m_config.EnableNtdllChecker) count++;
        if (m_config.EnableEtwMonitor) count++;
        if (m_config.EnableAmsiMonitor) count++;
        if (m_config.EnableThreadAnalyzer) count++;
        if (m_config.EnableModuleInspector) count++;
        if (m_config.EnableSyscallDetector) count++;
        if (m_config.EnableBehaviorMonitor) count++;
        if (m_config.EnableAntiDebugDetector) count++;
        if (m_config.EnableCallStackInspector) count++;
        if (m_config.EnableSysmonAudit) count++;
        return count;
    }

    EngineConfig       m_config;
    TelemetryCollector m_telemetry;
    std::atomic_bool   m_running;
};

} // namespace EDR

#endif // EDR_ENGINE_HPP
