#pragma once

#include <windows.h>
#include <winevt.h>
#include <chrono>
#include <cctype>
#include <memory>
#include <string>
#include <vector>
#include "telemetry.hpp"

#pragma comment(lib, "wevtapi.lib")

namespace EDR {

class SysmonAudit {
public:
    ModuleResult Check(HANDLE process, DWORD pid) const {
        ModuleResult result("Sysmon Audit");
        const auto start = std::chrono::steady_clock::now();
        QueryEvents(process, pid, result);
        result.Diagnostics.push_back(
            "INJ-002/003/006/007/008/009 require allocation, memory-write, APC, "
            "thread-context or section-map telemetry not exposed by Sysmon 7/8/10/25.");
        result.ScanTimeMs = std::chrono::duration<double, std::milli>(
            std::chrono::steady_clock::now() - start).count();
        return result;
    }

private:
    using EventHandle = std::unique_ptr<void, decltype(&EvtClose)>;

    static std::string EventField(EVT_HANDLE record, const wchar_t* name) {
        DWORD required = 0, count = 0;
        EvtRender(nullptr, record, EvtRenderEventXml, 0, nullptr, &required, &count);
        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || required < sizeof(wchar_t)) return {};
        std::vector<wchar_t> xml((required + sizeof(wchar_t) - 1) / sizeof(wchar_t));
        if (!EvtRender(nullptr, record, EvtRenderEventXml, required, xml.data(),
                &required, &count)) return {};
        const std::wstring text(xml.data());
        std::wstring marker = L"Name='" + std::wstring(name) + L"'>";
        auto start = text.find(marker);
        if (start == std::wstring::npos) {
            marker = L"Name=\"" + std::wstring(name) + L"\">";
            start = text.find(marker);
        }
        if (start == std::wstring::npos) return {};
        start += marker.size();
        const auto end = text.find(L"</Data>", start);
        if (end == std::wstring::npos) return {};
        const std::wstring value = text.substr(start, end - start);
        const int size = WideCharToMultiByte(CP_UTF8, 0, value.data(),
            static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
        if (size <= 0) return {};
        std::string converted(static_cast<size_t>(size), '\0');
        WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()),
            converted.data(), size, nullptr, nullptr);
        return converted;
    }

    static void QueryEvents(HANDLE process, DWORD pid, ModuleResult& result) {
        FILETIME created = {}, exited = {}, kernel = {}, user = {};
        if (!GetProcessTimes(process, &created, &exited, &kernel, &user)) {
            result.Diagnostics.push_back("Process creation time unavailable (Win32 " +
                std::to_string(GetLastError()) + ").");
            return;
        }
        const ULONGLONG creationTime =
            (static_cast<ULONGLONG>(created.dwHighDateTime) << 32) | created.dwLowDateTime;
        const auto pidText = std::to_wstring(pid);
        const auto filter =
            L"*[System[TimeCreated[timediff(@SystemTime) <= 86400000]] and "
            L"((System[EventID=8 or EventID=10] and "
            L"EventData[Data[@Name='TargetProcessId']='" + pidText + L"']) or "
            L"(System[(EventID=1 or EventID=3 or EventID=7 or EventID=11 or "
            L"EventID=12 or EventID=13 or EventID=14 or EventID=22 or EventID=25)] "
            L"and EventData[Data[@Name='ProcessId']='" + pidText + L"']))]";

        const EventHandle query(EvtQuery(nullptr, L"Microsoft-Windows-Sysmon/Operational",
            filter.c_str(), EvtQueryChannelPath | EvtQueryReverseDirection), &EvtClose);
        if (!query) {
            result.Diagnostics.push_back("Sysmon log unavailable (Win32 " +
                std::to_string(GetLastError()) + ").");
            return;
        }

        const EventHandle context(EvtCreateRenderContext(0, nullptr, EvtRenderContextSystem),
            &EvtClose);
        if (!context) {
            result.Diagnostics.push_back("Cannot read Sysmon event properties (Win32 " +
                std::to_string(GetLastError()) + ").");
            return;
        }

        constexpr unsigned eventLimit = 128;
        bool readSucceeded = false;
        for (unsigned index = 0; index < eventLimit; ++index) {
            EVT_HANDLE record = nullptr;
            DWORD returned = 0;
            if (!EvtNext(query.get(), 1, &record, 1000, 0, &returned)) {
                const DWORD error = GetLastError();
                if (error == ERROR_NO_MORE_ITEMS) {
                    if (!readSucceeded) ++result.ChecksRun;
                } else {
                    result.Diagnostics.push_back("Sysmon reading interrupted (Win32 " +
                        std::to_string(error) + ").");
                }
                return;
            }
            const EventHandle event(record, &EvtClose);
            if (!event || returned != 1) {
                result.Diagnostics.push_back("Sysmon returned an incomplete record.");
                return;
            }
            readSucceeded = true;
            RecordObservation(context.get(), event.get(), creationTime, result);
        }
        result.Diagnostics.push_back("Sysmon report limited to the newest 128 matching records.");
    }

    static void RecordObservation(EVT_HANDLE context, EVT_HANDLE record,
                                  ULONGLONG creationTime, ModuleResult& result) {
        DWORD required = 0, count = 0;
        const BOOL rendered = EvtRender(context, record, EvtRenderEventValues,
            0, nullptr, &required, &count);
        if (rendered || GetLastError() != ERROR_INSUFFICIENT_BUFFER || required == 0) {
            result.Diagnostics.push_back("Sysmon record metadata unavailable.");
            return;
        }
        std::vector<EVT_VARIANT> values((required + sizeof(EVT_VARIANT) - 1) /
            sizeof(EVT_VARIANT));
        if (!EvtRender(context, record, EvtRenderEventValues, required,
            values.data(), &required, &count) || count <= EvtSystemEventRecordId) {
            result.Diagnostics.push_back("Sysmon record metadata could not be decoded.");
            return;
        }

        const auto& id = values[EvtSystemEventID];
        const auto& time = values[EvtSystemTimeCreated];
        const auto& recordId = values[EvtSystemEventRecordId];
        if (id.Type != EvtVarTypeUInt16 || time.Type != EvtVarTypeFileTime ||
            recordId.Type != EvtVarTypeUInt64) {
            result.Diagnostics.push_back("Sysmon record metadata has unexpected types.");
            return;
        }

        ++result.ChecksRun;
        if (time.FileTimeVal < creationTime) return;

        auto detail = "Sysmon event " + std::to_string(id.UInt16Val) +
            ", record " + std::to_string(recordId.UInt64Val);
        switch (id.UInt16Val) {
            case 1: {
                const auto image = EventField(record, L"Image");
                const auto commandLine = EventField(record, L"CommandLine");
                const auto parent = EventField(record, L"ParentImage");
                if (!image.empty()) detail += ", image " + image;
                if (!commandLine.empty()) detail += ", command line " + commandLine;
                if (!parent.empty()) detail += ", parent " + parent;
                result.Alerts.emplace_back(Severity::INFO,
                    DetectionCategory::PROCESS_CREATE_EVENT,
                    "Sysmon recorded target process creation", detail);
                break;
            }
            case 3: {
                const auto protocol = EventField(record, L"Protocol");
                const auto destinationIp = EventField(record, L"DestinationIp");
                const auto destinationPort = EventField(record, L"DestinationPort");
                if (!protocol.empty()) detail += ", protocol " + protocol;
                if (!destinationIp.empty()) detail += ", destination " + destinationIp;
                if (!destinationPort.empty()) detail += ":" + destinationPort;
                result.Alerts.emplace_back(Severity::INFO,
                    DetectionCategory::NETWORK_CONNECT_EVENT,
                    "Sysmon recorded a network connection", detail);
                break;
            }
            case 7:
                if (const auto image = EventField(record, L"ImageLoaded"); !image.empty()) {
                    detail += ", image " + image;
                }
                result.Alerts.emplace_back(Severity::INFO, DetectionCategory::MODULE_LOAD_EVENT,
                    "Sysmon a rapproche une image chargee du processus cible", detail);
                break;
            case 11: {
                const auto target = EventField(record, L"TargetFilename");
                if (!target.empty()) detail += ", file " + target;
                result.Alerts.emplace_back(Severity::INFO,
                    DetectionCategory::FILE_CREATE_EVENT,
                    "Sysmon recorded file creation", detail);
                break;
            }
            case 12:
            case 13:
            case 14: {
                const auto object = EventField(record, L"TargetObject");
                const auto eventType = EventField(record, L"EventType");
                if (!eventType.empty()) detail += ", action " + eventType;
                if (!object.empty()) detail += ", object " + object;
                result.Alerts.emplace_back(Severity::INFO,
                    DetectionCategory::REGISTRY_EVENT,
                    "Sysmon recorded a registry change", detail);
                break;
            }
            case 22: {
                const auto queryName = EventField(record, L"QueryName");
                const auto queryResults = EventField(record, L"QueryResults");
                if (!queryName.empty()) detail += ", query " + queryName;
                if (!queryResults.empty()) detail += ", results " + queryResults;
                result.Alerts.emplace_back(Severity::INFO,
                    DetectionCategory::DNS_QUERY_EVENT,
                    "Sysmon recorded a DNS query", detail);
                break;
            }
            case 8:
                if (const auto source = EventField(record, L"SourceImage"); !source.empty())
                    detail += ", source " + source;
                if (const auto start = EventField(record, L"StartAddress"); !start.empty())
                    detail += ", start " + start;
                result.Alerts.emplace_back(Severity::MEDIUM, DetectionCategory::THREAD_INJECTION,
                    "INJ-004: Sysmon recorded a remote thread in the target process",
                    "INJ-004: " + detail);
                break;
            case 10: {
                const auto source = EventField(record, L"SourceImage");
                const auto granted = EventField(record, L"GrantedAccess");
                if (!source.empty()) detail += ", source " + source;
                if (!granted.empty()) detail += ", granted access " + granted;
                std::string lowered = granted;
                for (auto& character : lowered)
                    character = static_cast<char>(tolower(static_cast<unsigned char>(character)));
                const bool allAccess = lowered == "0x1fffff" || lowered == "0x1f0fff";
                result.Alerts.emplace_back(allAccess ? Severity::MEDIUM : Severity::INFO,
                    DetectionCategory::PROCESS_ACCESS_EVENT,
                    allAccess ? "INJ-001: another process received full access to the target" :
                        "Sysmon recorded access to the target process",
                    std::string(allAccess ? "INJ-001: " : "") + detail);
                break;
            }
            case 25:
                result.Alerts.emplace_back(Severity::HIGH, DetectionCategory::PROCESS_TAMPERING,
                    "INJ-010: Sysmon reported process image tampering",
                    "INJ-010: " + detail);
                break;
            default:
                return;
        }
        ++result.DetectionsFound;
    }
};

} // namespace EDR
