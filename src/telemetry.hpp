#pragma once
// =============================================================================
// EDR Simulator - Telemetry & Alert System
// =============================================================================
// Collects detection events and writes scan reports with execution status.
// =============================================================================

#ifndef EDR_TELEMETRY_HPP
#define EDR_TELEMETRY_HPP

#include <windows.h>
#include <string>
#include <vector>
#include <map>
#include <ctime>
#include <cstdio>
#include <algorithm>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <tuple>
#include "colors.hpp"

namespace EDR {

inline std::string ProcessNameToAnsi(const wchar_t* name) {
    const int size = WideCharToMultiByte(CP_ACP, 0, name, -1, nullptr, 0, nullptr, nullptr);
    if (size <= 1) return {};

    std::string converted(static_cast<size_t>(size), '\0');
    if (!WideCharToMultiByte(CP_ACP, 0, name, -1, converted.data(), size, nullptr, nullptr)) {
        return {};
    }

    converted.pop_back();
    return converted;
}

// Alert severity levels
enum class Severity {
    INFO     = 0,   // Informational, no action needed
    LOW      = 1,   // Minor suspicious activity
    MEDIUM   = 2,   // Moderate suspicious activity
    HIGH     = 3,   // Likely malicious activity
    CRITICAL = 4    // Confirmed malicious activity
};

// Detection categories matching lab exercises
enum class DetectionCategory {
    MEMORY_RWX,             // RWX memory pages
    MEMORY_SHELLCODE,       // Shellcode signatures in memory
    MEMORY_UNBACKED,        // Unbacked executable memory
    NTDLL_HOOK,             // NTDLL function patching/hooking
    ETW_PATCH,              // ETW function patching
    AMSI_PATCH,             // AMSI function patching
    THREAD_SUSPICIOUS,      // Suspicious thread creation
    THREAD_INJECTION,       // Remote thread injection
    MODULE_STOMPING,        // Module .text section overwritten
    MODULE_UNSIGNED,        // Unsigned loaded modules
    MODULE_SIGNATURE_UNTRUSTED,
    MODULE_FILE_MISSING,
    SYSCALL_DIRECT,         // Direct syscall instructions
    SYSCALL_STUB,           // Syscall stubs in non-standard locations
    PROCESS_HOLLOW,         // Process hollowing indicators
    APC_INJECTION,          // APC-based injection
    CALLSTACK_SPOOF,        // Spoofed call stacks
    CALLSTACK_UNBACKED,     // Call stack with unbacked addresses
    ANTIDEBUG_PEB,          // Anti-debug via PEB flags
    ANTIDEBUG_TIMING,       // Anti-debug via timing checks
    ANTIDEBUG_HWBP,         // Hardware breakpoint manipulation
    DEBUGGER_PRESENT,
    SANDBOX_DETECT,         // Sandbox/VM detection code
    SLEEP_ENCRYPT,          // Sleep obfuscation / memory encryption
    STRING_OBFUSCATION,     // Obfuscated strings detected
    ENCRYPTION_PAYLOAD,     // Encrypted payload in memory
    APPLOCKER_BYPASS,       // AppLocker bypass attempt
    HEAVENS_GATE,           // WoW64 transition (Heaven's Gate)
    BEHAVIOR_SUSPICIOUS,    // General suspicious behavior
    PROCESS_ACCESS_EVENT,
    PROCESS_TAMPERING,
    FILE_IOC_MATCH,
    FILE_SIGNATURE_MATCH,
    FILE_PE_ANOMALY,
    FILE_EXTENSION_MISMATCH,
    FILE_SIGNATURE_UNTRUSTED,
    FILE_AMSI_BYPASS_INDICATOR,
    FILE_SUSPICIOUS_API,
    FILE_SUSPICIOUS_DLL,
    FILE_SUSPICIOUS_COMMAND,
    FILE_PERSISTENCE_INDICATOR,
    FILE_CREDENTIAL_INDICATOR,
    FILE_ANTI_ANALYSIS_INDICATOR,
    FILE_INJECTION_CAPABILITY,
    FILE_CREDENTIAL_DUMPING_CAPABILITY,
    MODULE_LOAD_EVENT,
    PROCESS_CREATE_EVENT,
    NETWORK_CONNECT_EVENT,
    FILE_CREATE_EVENT,
    REGISTRY_EVENT,
    DNS_QUERY_EVENT,
};

inline const char* CategoryToString(DetectionCategory cat) {
    switch (cat) {
        case DetectionCategory::MEMORY_RWX:         return "MEMORY:RWX_PAGE";
        case DetectionCategory::MEMORY_SHELLCODE:    return "MEMORY:SHELLCODE";
        case DetectionCategory::MEMORY_UNBACKED:     return "MEMORY:UNBACKED_EXEC";
        case DetectionCategory::NTDLL_HOOK:          return "INTEGRITY:NTDLL_PATCH";
        case DetectionCategory::ETW_PATCH:           return "INTEGRITY:ETW_PATCH";
        case DetectionCategory::AMSI_PATCH:          return "INTEGRITY:AMSI_PATCH";
        case DetectionCategory::THREAD_SUSPICIOUS:   return "THREAD:SUSPICIOUS";
        case DetectionCategory::THREAD_INJECTION:    return "THREAD:INJECTION";
        case DetectionCategory::MODULE_STOMPING:     return "MODULE:STOMPING";
        case DetectionCategory::MODULE_UNSIGNED:     return "MODULE:UNSIGNED";
        case DetectionCategory::MODULE_SIGNATURE_UNTRUSTED: return "MODULE:SIGNATURE_UNTRUSTED";
        case DetectionCategory::MODULE_FILE_MISSING: return "MODULE:FILE_MISSING";
        case DetectionCategory::SYSCALL_DIRECT:      return "SYSCALL:DIRECT";
        case DetectionCategory::SYSCALL_STUB:        return "SYSCALL:STUB";
        case DetectionCategory::PROCESS_HOLLOW:      return "INJECTION:HOLLOW";
        case DetectionCategory::APC_INJECTION:       return "INJECTION:APC";
        case DetectionCategory::CALLSTACK_SPOOF:     return "STACK:SPOOFED";
        case DetectionCategory::CALLSTACK_UNBACKED:  return "STACK:UNBACKED";
        case DetectionCategory::ANTIDEBUG_PEB:       return "ANTIDEBUG:PEB";
        case DetectionCategory::ANTIDEBUG_TIMING:    return "ANTIDEBUG:TIMING";
        case DetectionCategory::ANTIDEBUG_HWBP:      return "ANTIDEBUG:HWBP";
        case DetectionCategory::DEBUGGER_PRESENT:  return "ANTIDEBUG:DEBUGGER_PRESENT";
        case DetectionCategory::SANDBOX_DETECT:      return "SANDBOX:DETECT";
        case DetectionCategory::SLEEP_ENCRYPT:       return "EVASION:SLEEP_CRYPT";
        case DetectionCategory::STRING_OBFUSCATION:  return "EVASION:STRING_OBFS";
        case DetectionCategory::ENCRYPTION_PAYLOAD:  return "EVASION:ENCRYPTED";
        case DetectionCategory::APPLOCKER_BYPASS:    return "POLICY:APPLOCKER";
        case DetectionCategory::HEAVENS_GATE:        return "EVASION:HEAVENS_GATE";
        case DetectionCategory::BEHAVIOR_SUSPICIOUS: return "BEHAVIOR:SUSPICIOUS";
        case DetectionCategory::PROCESS_ACCESS_EVENT: return "BEHAVIOR:PROCESS_ACCESS_EVENT";
        case DetectionCategory::PROCESS_TAMPERING: return "INTEGRITY:PROCESS_TAMPERING";
        case DetectionCategory::FILE_IOC_MATCH: return "ANTIVIRUS:IOC_MATCH";
        case DetectionCategory::FILE_SIGNATURE_MATCH: return "ANTIVIRUS:SIGNATURE_MATCH";
        case DetectionCategory::FILE_PE_ANOMALY: return "ANTIVIRUS:PE_ANOMALY";
        case DetectionCategory::FILE_EXTENSION_MISMATCH: return "ANTIVIRUS:EXTENSION_MISMATCH";
        case DetectionCategory::FILE_SIGNATURE_UNTRUSTED: return "ANTIVIRUS:SIGNATURE_UNTRUSTED";
        case DetectionCategory::FILE_AMSI_BYPASS_INDICATOR: return "ANTIVIRUS:AMSI_BYPASS_INDICATOR";
        case DetectionCategory::FILE_SUSPICIOUS_API: return "ANTIVIRUS:SUSPICIOUS_API";
        case DetectionCategory::FILE_SUSPICIOUS_DLL: return "ANTIVIRUS:SUSPICIOUS_DLL";
        case DetectionCategory::FILE_SUSPICIOUS_COMMAND: return "ANTIVIRUS:SUSPICIOUS_COMMAND";
        case DetectionCategory::FILE_PERSISTENCE_INDICATOR: return "ANTIVIRUS:PERSISTENCE_INDICATOR";
        case DetectionCategory::FILE_CREDENTIAL_INDICATOR: return "ANTIVIRUS:CREDENTIAL_INDICATOR";
        case DetectionCategory::FILE_ANTI_ANALYSIS_INDICATOR: return "ANTIVIRUS:ANTI_ANALYSIS_INDICATOR";
        case DetectionCategory::FILE_INJECTION_CAPABILITY: return "ANTIVIRUS:INJECTION_CAPABILITY";
        case DetectionCategory::FILE_CREDENTIAL_DUMPING_CAPABILITY: return "ANTIVIRUS:CREDENTIAL_DUMPING_CAPABILITY";
        case DetectionCategory::MODULE_LOAD_EVENT: return "MODULE:SYSMON_IMAGE_LOAD";
        case DetectionCategory::PROCESS_CREATE_EVENT: return "PROCESS:SYSMON_CREATE";
        case DetectionCategory::NETWORK_CONNECT_EVENT: return "NETWORK:SYSMON_CONNECT";
        case DetectionCategory::FILE_CREATE_EVENT: return "FILE:SYSMON_CREATE";
        case DetectionCategory::REGISTRY_EVENT: return "REGISTRY:SYSMON_CHANGE";
        case DetectionCategory::DNS_QUERY_EVENT: return "NETWORK:SYSMON_DNS";
    }
    return "UNKNOWN";
}

inline const char* SeverityToString(Severity sev) {
    switch (sev) {
        case Severity::INFO:     return "INFO";
        case Severity::LOW:      return "LOW";
        case Severity::MEDIUM:   return "MEDIUM";
        case Severity::HIGH:     return "HIGH";
        case Severity::CRITICAL: return "CRITICAL";
    }
    return "UNKNOWN";
}

// Single detection alert
struct Alert {
    Severity          Level;
    DetectionCategory Category;
    std::string       Description;
    std::string       Details;
    uint64_t          Address;      // Memory address if applicable
    DWORD             ThreadId;     // Thread ID if applicable
    time_t            Timestamp;

    Alert() : Level(Severity::INFO), Category(DetectionCategory::BEHAVIOR_SUSPICIOUS),
              Address(0), ThreadId(0), Timestamp(time(nullptr)) {}

    Alert(Severity sev, DetectionCategory cat, const std::string& desc,
          const std::string& detail = "", uint64_t addr = 0, DWORD tid = 0)
        : Level(sev), Category(cat), Description(desc), Details(detail),
          Address(addr), ThreadId(tid), Timestamp(time(nullptr)) {}
};

// Detection module result
struct ModuleResult {
    std::string          ModuleName;
    int                  ChecksRun;
    int                  DetectionsFound;
    std::vector<Alert>   Alerts;
    std::vector<std::string> Diagnostics;
    double               ScanTimeMs;

    ModuleResult(const std::string& name = "")
        : ModuleName(name), ChecksRun(0), DetectionsFound(0), ScanTimeMs(0) {}
};

enum class ScanStatus {
    Completed,
    NoChecks,
    OpenFailed,
    TargetExited,
    ProcessWaitFailed
};

inline const char* ScanStatusName(ScanStatus status) {
    switch (status) {
        case ScanStatus::Completed:         return "completed";
        case ScanStatus::NoChecks:          return "no_checks";
        case ScanStatus::OpenFailed:        return "open_failed";
        case ScanStatus::TargetExited:      return "target_exited";
        case ScanStatus::ProcessWaitFailed: return "process_wait_failed";
    }
    return "unknown";
}

// Full scan report
class ScanReport {
public:
    std::string              TargetProcess;
    DWORD                    TargetPID;
    std::vector<ModuleResult> ModuleResults;
    time_t                   ScanStart;
    time_t                   ScanEnd;
    bool                     Continuous;
    int                      ScanNumber;
    ScanStatus               Status;
    DWORD                    Win32Error;

    ScanReport() : TargetPID(0), ScanStart(0), ScanEnd(0),
                   Continuous(false), ScanNumber(0),
                   Status(ScanStatus::Completed), Win32Error(ERROR_SUCCESS) {}

    int TotalDetections() const {
        int total = 0;
        for (auto& m : ModuleResults) total += m.DetectionsFound;
        return total;
    }

    int TotalChecks() const {
        int total = 0;
        for (auto& m : ModuleResults) total += m.ChecksRun;
        return total;
    }

    int MaxSeverity() const {
        int maxSev = 0;
        for (auto& m : ModuleResults) {
            for (auto& a : m.Alerts) {
                if ((int)a.Level > maxSev) maxSev = (int)a.Level;
            }
        }
        return maxSev;
    }

    struct SummaryItem {
        Severity Level;
        std::string Category, Module, Target, Observed;
        unsigned Occurrences;
        time_t FirstSeen, LastSeen;
    };

    std::vector<SummaryItem> Summary() const {
        std::vector<SummaryItem> items;
        std::map<std::tuple<int, std::string, std::string, std::string>, size_t> index;
        for (const auto& module : ModuleResults) for (const auto& alert : module.Alerts) {
            const std::string observed = alert.Details.empty() ? alert.Description : alert.Details;
            const auto key = std::make_tuple(static_cast<int>(alert.Level),
                std::string(CategoryToString(alert.Category)), module.ModuleName, observed);
            const auto found = index.find(key);
            if (found == index.end()) {
                index[key] = items.size();
                items.push_back({alert.Level, CategoryToString(alert.Category), module.ModuleName,
                    TargetProcess, observed, 1, alert.Timestamp, alert.Timestamp});
            } else {
                auto& item = items[found->second];
                ++item.Occurrences;
                item.FirstSeen = (std::min)(item.FirstSeen, alert.Timestamp);
                item.LastSeen = (std::max)(item.LastSeen, alert.Timestamp);
            }
        }
        return items;
    }

    static int EvasionPenalty(Severity level, const std::string& category) {
        if (level == Severity::INFO) return 0;
        if (category == "ANTIVIRUS:PE_ANOMALY" && level == Severity::LOW) return 5;
        if (category == "MODULE:UNSIGNED" && level == Severity::LOW) return 5;
        if (category == "ANTIVIRUS:IOC_MATCH" ||
            category == "ANTIVIRUS:SIGNATURE_MATCH") return 100;
        if (category == "MEMORY:SHELLCODE" ||
            category == "SYSCALL:STUB" ||
            category == "INTEGRITY:NTDLL_PATCH" ||
            category == "INTEGRITY:ETW_PATCH" ||
            category == "INTEGRITY:AMSI_PATCH" ||
            category == "MODULE:STOMPING" ||
            category == "THREAD:INJECTION" ||
            category == "INTEGRITY:PROCESS_TAMPERING" ||
            category == "ANTIVIRUS:AMSI_BYPASS_INDICATOR") return 50;
        if (category == "MEMORY:RWX_PAGE" ||
            category == "MEMORY:UNBACKED_EXEC" ||
            category == "THREAD:SUSPICIOUS" ||
            category == "SYSCALL:DIRECT" ||
            category == "STACK:UNBACKED" ||
            category == "MODULE:SIGNATURE_UNTRUSTED" ||
            category == "ANTIVIRUS:SIGNATURE_UNTRUSTED" ||
            category == "ANTIVIRUS:INJECTION_CAPABILITY" ||
            category == "ANTIVIRUS:CREDENTIAL_DUMPING_CAPABILITY") return 35;
        if (category == "ANTIVIRUS:PE_ANOMALY" ||
            category == "ANTIVIRUS:EXTENSION_MISMATCH" ||
            category == "MODULE:FILE_MISSING" ||
            category == "BEHAVIOR:SUSPICIOUS" ||
            category.rfind("ANTIDEBUG:", 0) == 0) return 20;
        return 10;
    }

    static int EvasionPenalty(const SummaryItem& item) {
        return EvasionPenalty(item.Level, item.Category);
    }

    int EvasionScore() const {
        if (TotalChecks() == 0) return -1;
        int penalties = 0;
        for (const auto& item : Summary()) {
            penalties += EvasionPenalty(item);
        }
        return (std::max)(0, 100 - penalties);
    }

    // Print formatted report to console
    void Print(bool verbose = false) const {
        char timeStr[64];
        struct tm tmBuf;
        localtime_s(&tmBuf, &ScanStart);
        strftime(timeStr, sizeof(timeStr), "%Y-%m-%d %H:%M:%S", &tmBuf);

        if (ScanNumber > 0) {
            PrintColored(Color::White, "\n  ═══ Scan #%d ═══ %s ═══\n",
                ScanNumber, timeStr);
        }

        PrintSection("SCAN REPORT");
        char buf[256];
        snprintf(buf, sizeof(buf), "Target: %s (PID: %lu)",
            TargetProcess.c_str(), TargetPID);
        PrintInfo(buf);
        snprintf(buf, sizeof(buf), "Scan Time: %s", timeStr);
        PrintInfo(buf);
        if (Status != ScanStatus::Completed) {
            snprintf(buf, sizeof(buf), "Scan status: %s (Win32 error: %lu)",
                ScanStatusName(Status), Win32Error);
            PrintWarn(buf);
            if (ModuleResults.empty()) return;
        }

        // Print each module's results
        for (auto& mod : ModuleResults) {
            printf("\n");
            PrintSubSection(mod.ModuleName.c_str());

            snprintf(buf, sizeof(buf), "Checks: %d | Detections: %d | Time: %.1fms",
                mod.ChecksRun, mod.DetectionsFound, mod.ScanTimeMs);

            if (mod.DetectionsFound == 0 && mod.ChecksRun > 0) {
                PrintOK(buf);
            } else {
                PrintWarn(buf);
            }
            if (verbose) {
                for (const auto& diagnostic : mod.Diagnostics) {
                    PrintInfo(diagnostic.c_str());
                }
            }

            // Print alerts
            for (auto& alert : mod.Alerts) {
                const std::string category = CategoryToString(alert.Category);
                snprintf(buf, sizeof(buf), "[EVASION -%d] [%s] %s",
                    EvasionPenalty(alert.Level, category), category.c_str(),
                    alert.Description.c_str());

                switch (alert.Level) {
                    case Severity::CRITICAL:
                        PrintCritical(buf);
                        break;
                    case Severity::HIGH:
                        PrintAlert(buf);
                        break;
                    case Severity::MEDIUM:
                        PrintWarn(buf);
                        break;
                    default:
                        PrintInfo(buf);
                        break;
                }

                if (!alert.Details.empty()) {
                    const std::string details = DisplayText(alert.Details, TargetProcess);
                    const std::string line = "      Detail: " + details;
                    PrintInfo(line.c_str());
                }

                if (alert.Address != 0) {
                    snprintf(buf, sizeof(buf), "      Address: 0x%llX",
                        (unsigned long long)alert.Address);
                    PrintInfo(buf);
                }
            }
        }

        // Print summary
        printf("\n");
        PrintSection("SUMMARY");

        int totalDet = TotalDetections();
        int totalChk = TotalChecks();

        // Category breakdown
        std::map<std::string, int> catCounts;
        for (auto& mod : ModuleResults) {
            for (auto& a : mod.Alerts) {
                catCounts[CategoryToString(a.Category)]++;
            }
        }

        if (!catCounts.empty()) {
            PrintSubSection("Detection Breakdown:");
            for (auto& kv : catCounts) {
                snprintf(buf, sizeof(buf), "  %-30s : %d", kv.first.c_str(), kv.second);
                PrintWarn(buf);
            }
        }

        PrintDetectionSummary(TargetProcess.c_str(), TargetPID, totalDet, totalChk);
        const auto summary = Summary();
        snprintf(buf, sizeof(buf), "Bilan deduplique (%zu observation%s):",
            summary.size(), summary.size() > 1 ? "s" : "");
        PrintSubSection(buf);
        for (const auto& item : summary) {
            const int penalty = EvasionPenalty(item);
            const std::string observation = DisplayObservation(item);
            const Color headingColor = penalty >= 50 ? Color::Red :
                penalty > 0 ? Color::Yellow : Color::Cyan;
            char firstSeen[32] = {}, lastSeen[32] = {};
            FormatSummaryTime(item.FirstSeen, firstSeen, sizeof(firstSeen));
            FormatSummaryTime(item.LastSeen, lastSeen, sizeof(lastSeen));

            PrintColored(headingColor, "\n    ┌─ [EVASION -%d] [%s]\n",
                penalty, item.Category.c_str());
            PrintColored(Color::DarkCyan, "    │  Module       : ");
            printf("%s\n", item.Module.c_str());
            PrintColored(Color::DarkCyan, "    │  Observation  : ");
            printf("%s\n", observation.c_str());
            PrintColored(Color::DarkCyan, "    └─ Occurrences  : ");
            printf("%u  |  First: %s  |  Last: %s\n",
                item.Occurrences, firstSeen, lastSeen);
        }
        printf("\n");
        if (EvasionScore() < 0) {
            PrintInfo("Evasion score: indisponible");
        } else {
            const int score = EvasionScore();
            const Color scoreColor = score >= 75 ? Color::Green :
                score >= 40 ? Color::Yellow : Color::Red;
            PrintColored(scoreColor, "    Evasion score: %d%%\n", score);
        }
    }

    static void FormatSummaryTime(time_t value, char* buffer, size_t size) {
        struct tm local = {};
        if (localtime_s(&local, &value) != 0 ||
            strftime(buffer, size, "%Y-%m-%d %H:%M:%S", &local) == 0) {
            snprintf(buffer, size, "indisponible");
        }
    }

    static std::string DisplayObservation(const SummaryItem& item) {
        return DisplayText(item.Observed, item.Target);
    }

    static std::string DisplayText(const std::string& text, const std::string& target) {
        std::string display = text;
        if (target.empty()) return display;
        size_t position = 0;
        while ((position = display.find(target, position)) != std::string::npos) {
            display.replace(position, target.size(), "[target]");
            position += 8;
        }
        return display;
    }

    static std::string EscapeJSON(const std::string& input) {
        if (input.empty()) return {};

        const auto size = static_cast<int>(input.size());
        const int length = MultiByteToWideChar(CP_ACP, 0, input.data(), size, nullptr, 0);
        if (length <= 0) return "[Windows text unavailable]";
        std::wstring text(static_cast<size_t>(length), L'\0');
        if (!MultiByteToWideChar(CP_ACP, 0, input.data(), size, text.data(), length)) {
            return "[Windows text unavailable]";
        }

        std::ostringstream out;
        for (wchar_t c : text) {
            switch (c) {
                case L'\"': out << "\\\""; break;
                case L'\\': out << "\\\\"; break;
                case L'\n': out << "\\n"; break;
                case L'\r': out << "\\r"; break;
                case L'\t': out << "\\t"; break;
                default:
                    if (c < 0x20 || c > 0x7e) {
                        out << "\\u" << std::hex << std::setw(4) << std::setfill('0')
                            << static_cast<unsigned>(c) << std::dec;
                    } else {
                        out << static_cast<char>(c);
                    }
            }
        }
        return out.str();
    }

    bool ExportJSON(const std::string& path) const {
        std::ofstream f(path, std::ios::binary);
        if (!f) return false;
        f << "{\n  \"target\": \"" << EscapeJSON(TargetProcess)
          << "\",\n  \"pid\": " << TargetPID << ",\n  \"scan_start_unix\": " << ScanStart
          << ",\n  \"scan_end_unix\": " << ScanEnd
          << ",\n  \"scan_number\": " << ScanNumber
          << ",\n  \"continuous\": " << (Continuous ? "true" : "false")
          << ",\n  \"status\": \"" << ScanStatusName(Status) << "\""
          << ",\n  \"win32_error\": " << Win32Error
          << ",\n  \"checks_attempted\": " << TotalChecks()
          << ",\n  \"alerts_count\": " << TotalDetections() << ",\n  \"modules\": [\n";
        for (size_t i = 0; i < ModuleResults.size(); ++i) {
            const auto& mod = ModuleResults[i];
            f << "    {\"name\":\"" << EscapeJSON(mod.ModuleName)
              << "\",\"checks_attempted\":" << mod.ChecksRun
              << ",\"detections\":" << mod.DetectionsFound
              << ",\"scan_time_ms\":" << mod.ScanTimeMs << ",\"diagnostics\":[";
            for (size_t j = 0; j < mod.Diagnostics.size(); ++j) {
                f << (j ? "," : "") << "\"" << EscapeJSON(mod.Diagnostics[j]) << "\"";
            }
            f << "],\"alerts\":[";
            for (size_t j = 0; j < mod.Alerts.size(); ++j) {
                const auto& a = mod.Alerts[j];
                const std::string category = CategoryToString(a.Category);
                f << (j ? "," : "") << "{\"severity\":\"" << SeverityToString(a.Level)
                  << "\",\"evasion_penalty\":" << EvasionPenalty(a.Level, category)
                  << ",\"category\":\"" << category
                  << "\",\"description\":\"" << EscapeJSON(a.Description)
                  << "\",\"details\":\"" << EscapeJSON(a.Details)
                  << "\",\"address\":" << a.Address
                  << ",\"thread_id\":" << a.ThreadId
                  << ",\"timestamp_unix\":" << a.Timestamp << "}";
            }
            f << "]}" << (i + 1 < ModuleResults.size() ? "," : "") << "\n";
        }
        f << "  ],\n  \"summary\": {\n    \"evasion_score_percent\": ";
        if (EvasionScore() < 0) f << "null"; else f << EvasionScore();
        f << ",\n    \"deduplicated_alerts\": [";
        const auto summary = Summary();
        for (size_t i = 0; i < summary.size(); ++i) {
            const auto& item = summary[i];
            f << (i ? "," : "") << "{\"evasion_penalty\":" << EvasionPenalty(item)
              << ",\"category\":\"" << EscapeJSON(item.Category)
              << "\",\"module\":\"" << EscapeJSON(item.Module)
              << "\",\"target\":\"" << EscapeJSON(item.Target)
              << "\",\"observed\":\"" << EscapeJSON(item.Observed)
              << "\",\"occurrences\":" << item.Occurrences
              << ",\"first_seen_unix\":" << item.FirstSeen
              << ",\"last_seen_unix\":" << item.LastSeen << "}";
        }
        f << "]\n  }\n}\n";
        f.close();
        return !f.fail();
    }

    // Export report to file
    bool ExportToFile(const std::string& path) const {
        FILE* f = nullptr;
        if (fopen_s(&f, path.c_str(), "w") != 0 || !f) return false;

        fprintf(f, "EDR Simulator Scan Report\n");
        fprintf(f, "========================\n");
        fprintf(f, "Target: %s (PID: %lu)\n", TargetProcess.c_str(), TargetPID);
        fprintf(f, "Scan: %d | Status: %s | Win32 error: %lu\n",
            ScanNumber, ScanStatusName(Status), Win32Error);

        char timeStr[64];
        struct tm tmBuf;
        localtime_s(&tmBuf, &ScanStart);
        strftime(timeStr, sizeof(timeStr), "%Y-%m-%d %H:%M:%S", &tmBuf);
        fprintf(f, "Time: %s\n\n", timeStr);

        for (auto& mod : ModuleResults) {
            fprintf(f, "[%s] Checks: %d | Detections: %d\n",
                mod.ModuleName.c_str(), mod.ChecksRun, mod.DetectionsFound);
            for (const auto& diagnostic : mod.Diagnostics) {
                fprintf(f, "  Diagnostic: %s\n", diagnostic.c_str());
            }

            for (auto& alert : mod.Alerts) {
                const std::string category = CategoryToString(alert.Category);
                fprintf(f, "  [EVASION -%d] [%s] %s\n",
                    EvasionPenalty(alert.Level, category), category.c_str(),
                    alert.Description.c_str());
                if (!alert.Details.empty()) {
                    const std::string details = DisplayText(alert.Details, TargetProcess);
                    fprintf(f, "    Detail: %s\n", details.c_str());
                }
                if (alert.Address)
                    fprintf(f, "    Address: 0x%llX\n", (unsigned long long)alert.Address);
            }
            fprintf(f, "\n");
        }

        int totalDet = TotalDetections();
        int totalChk = TotalChecks();
        fprintf(f, "DETECTION SUMMARY\n");
        fprintf(f, "-----------------\n");
        fprintf(f, "Alerts: %d | Heuristic checks attempted: %d\n", totalDet, totalChk);
        fprintf(f, "EVASION SCORE: ");
        if (EvasionScore() < 0) fprintf(f, "indisponible\n");
        else fprintf(f, "%d%%\n", EvasionScore());
        const auto summary = Summary();
        fprintf(f, "\nDEDUPLICATED DETECTIONS (%zu)\n", summary.size());
        for (const auto& item : summary) {
            const std::string observation = DisplayObservation(item);
            char firstSeen[32] = {}, lastSeen[32] = {};
            FormatSummaryTime(item.FirstSeen, firstSeen, sizeof(firstSeen));
            FormatSummaryTime(item.LastSeen, lastSeen, sizeof(lastSeen));
            fprintf(f, "\n  [EVASION -%d] [%s]\n",
                EvasionPenalty(item), item.Category.c_str());
            fprintf(f, "    Module      : %s\n", item.Module.c_str());
            fprintf(f, "    Observation : %s\n", observation.c_str());
            fprintf(f, "    Occurrences : %u | First: %s | Last: %s\n",
                item.Occurrences, firstSeen, lastSeen);
        }

        const bool writeSucceeded = ferror(f) == 0;
        return fclose(f) == 0 && writeSucceeded;
    }

    bool Export(const std::string& path) const {
        if (path.size() >= 5 && path.compare(path.size() - 5, 5, ".json") == 0) {
            return ExportJSON(path);
        }
        return ExportToFile(path);
    }
};

// Side-by-side comparison of two process scans using the same detection set.
class ComparisonReport {
public:
    ScanReport Left;
    ScanReport Right;

    void Print() const {
        PrintSection("EVASION COMPARISON");
        char buffer[512];
        PrintTarget("A", Left, buffer, sizeof(buffer));
        PrintTarget("B", Right, buffer, sizeof(buffer));
        if (Left.EvasionScore() >= 0 && Right.EvasionScore() >= 0) {
            const int delta = Right.EvasionScore() - Left.EvasionScore();
            snprintf(buffer, sizeof(buffer),
                "Delta B - A: %+d points | meilleur score: %s", delta,
                delta > 0 ? "B" : delta < 0 ? "A" : "egalite");
            PrintInfo(buffer);
        } else {
            PrintInfo("Delta: indisponible");
        }

        const auto left = Index(Left), right = Index(Right);
        PrintItems("Detections communes", Intersection(left, right));
        PrintItems("Propres a A", Difference(left, right));
        PrintItems("Propres a B", Difference(right, left));
    }

    bool Export(const std::string& path) const {
        return path.size() >= 5 && path.compare(path.size() - 5, 5, ".json") == 0
            ? ExportJSON(path) : ExportText(path);
    }

private:
    using ItemMap = std::map<std::string, ScanReport::SummaryItem>;

    static std::string Key(const ScanReport::SummaryItem& item) {
        return item.Category + "\n" + item.Module + "\n" + item.Observed;
    }

    static ItemMap Index(const ScanReport& report) {
        ItemMap items;
        for (const auto& item : report.Summary()) items.emplace(Key(item), item);
        return items;
    }

    static std::vector<ScanReport::SummaryItem> Intersection(
            const ItemMap& first, const ItemMap& second) {
        std::vector<ScanReport::SummaryItem> result;
        for (const auto& entry : first) {
            if (second.count(entry.first)) result.push_back(entry.second);
        }
        return result;
    }

    static std::vector<ScanReport::SummaryItem> Difference(
            const ItemMap& first, const ItemMap& second) {
        std::vector<ScanReport::SummaryItem> result;
        for (const auto& entry : first) {
            if (!second.count(entry.first)) result.push_back(entry.second);
        }
        return result;
    }

    static void PrintTarget(const char* label, const ScanReport& report,
                            char* buffer, size_t size) {
        if (report.EvasionScore() < 0) {
            snprintf(buffer, size, "%s: %s (PID %lu) | Evasion score indisponible",
                label, report.TargetProcess.c_str(), report.TargetPID);
        } else {
            snprintf(buffer, size, "%s: %s (PID %lu) | Evasion score %d%% | %d alertes",
                label, report.TargetProcess.c_str(), report.TargetPID,
                report.EvasionScore(), report.TotalDetections());
        }
        PrintInfo(buffer);
    }

    static void PrintItems(const char* title,
                           const std::vector<ScanReport::SummaryItem>& items) {
        char buffer[512];
        snprintf(buffer, sizeof(buffer), "%s: %zu", title, items.size());
        PrintSubSection(buffer);
        for (const auto& item : items) {
            snprintf(buffer, sizeof(buffer), "[-%d] [%s] %s | %s",
                ScanReport::EvasionPenalty(item), item.Category.c_str(),
                item.Module.c_str(), item.Observed.c_str());
            PrintWarn(buffer);
        }
    }

    static void WriteScore(std::ostream& output, const ScanReport& report) {
        if (report.EvasionScore() < 0) output << "null";
        else output << report.EvasionScore();
    }

    static void WriteItemsJSON(std::ostream& output,
                               const std::vector<ScanReport::SummaryItem>& items) {
        output << "[";
        for (size_t i = 0; i < items.size(); ++i) {
            const auto& item = items[i];
            output << (i ? "," : "")
                << "{\"category\":\"" << ScanReport::EscapeJSON(item.Category)
                << "\",\"module\":\"" << ScanReport::EscapeJSON(item.Module)
                << "\",\"observed\":\"" << ScanReport::EscapeJSON(item.Observed)
                << "\",\"evasion_penalty\":" << ScanReport::EvasionPenalty(item) << "}";
        }
        output << "]";
    }

    bool ExportJSON(const std::string& path) const {
        std::ofstream output(path, std::ios::binary);
        if (!output) return false;
        const auto left = Index(Left), right = Index(Right);
        output << "{\n  \"mode\": \"compare\",\n"
            << "  \"left\": {\"target\":\"" << ScanReport::EscapeJSON(Left.TargetProcess)
            << "\",\"pid\":" << Left.TargetPID << ",\"evasion_score_percent\":";
        WriteScore(output, Left);
        output << "},\n  \"right\": {\"target\":\""
            << ScanReport::EscapeJSON(Right.TargetProcess) << "\",\"pid\":"
            << Right.TargetPID << ",\"evasion_score_percent\":";
        WriteScore(output, Right);
        output << "},\n  \"evasion_score_delta\":";
        if (Left.EvasionScore() < 0 || Right.EvasionScore() < 0) output << "null";
        else output << Right.EvasionScore() - Left.EvasionScore();
        output << ",\n  \"shared_detections\":";
        WriteItemsJSON(output, Intersection(left, right));
        output << ",\n  \"left_only_detections\":";
        WriteItemsJSON(output, Difference(left, right));
        output << ",\n  \"right_only_detections\":";
        WriteItemsJSON(output, Difference(right, left));
        output << "\n}\n";
        output.close();
        return !output.fail();
    }

    bool ExportText(const std::string& path) const {
        std::ofstream output(path);
        if (!output) return false;
        output << "EDR Simulator Comparison Report\n"
            << "A: " << Left.TargetProcess << " (PID " << Left.TargetPID << ") | ";
        if (Left.EvasionScore() < 0) output << "indisponible";
        else output << Left.EvasionScore() << "%";
        output << "\nB: " << Right.TargetProcess << " (PID " << Right.TargetPID << ") | ";
        if (Right.EvasionScore() < 0) output << "indisponible";
        else output << Right.EvasionScore() << "%";
        output << "\nDelta B - A: ";
        if (Left.EvasionScore() < 0 || Right.EvasionScore() < 0) output << "indisponible";
        else output << Right.EvasionScore() - Left.EvasionScore() << " points";
        const auto left = Index(Left), right = Index(Right);
        WriteItemsText(output, "Detections communes", Intersection(left, right));
        WriteItemsText(output, "Propres a A", Difference(left, right));
        WriteItemsText(output, "Propres a B", Difference(right, left));
        output.close();
        return !output.fail();
    }

    static void WriteItemsText(std::ostream& output, const char* title,
                               const std::vector<ScanReport::SummaryItem>& items) {
        output << "\n\n" << title << ": " << items.size() << "\n";
        for (const auto& item : items) {
            output << "  [-" << ScanReport::EvasionPenalty(item) << "] ["
                << item.Category << "] " << item.Module << " | " << item.Observed << "\n";
        }
    }
};

// Telemetry collector - aggregates data across scans
class TelemetryCollector {
public:
    std::vector<ScanReport>  Reports;
    std::vector<Alert>       RealTimeAlerts;
    int                      ScanCount;

    TelemetryCollector() : ScanCount(0) {}

    void AddReport(const ScanReport& report) {
        Reports.push_back(report);
        ScanCount++;
    }

    void AddRealTimeAlert(const Alert& alert) {
        RealTimeAlerts.push_back(alert);
    }

    // Print trend analysis across multiple scans
    void PrintTrend() const {
        if (Reports.size() < 2) return;

        PrintSection("TREND ANALYSIS");

        char buf[256];
        for (size_t i = 0; i < Reports.size(); i++) {
            const auto& report = Reports[i];
            snprintf(buf, sizeof(buf), "Scan #%d: %s | %d alerts / %d checks",
                report.ScanNumber, ScanStatusName(report.Status),
                report.TotalDetections(), report.TotalChecks());
            PrintInfo(buf);
        }
    }

    ScanReport ConsolidatedReport() const {
        if (Reports.empty()) return {};
        ScanReport consolidated = Reports.back();
        consolidated.ModuleResults.clear();
        consolidated.ScanStart = Reports.front().ScanStart;
        for (const auto& report : Reports) {
            consolidated.ModuleResults.insert(consolidated.ModuleResults.end(),
                report.ModuleResults.begin(), report.ModuleResults.end());
        }
        return consolidated;
    }
};

} // namespace EDR

#endif // EDR_TELEMETRY_HPP
