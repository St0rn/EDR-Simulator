#pragma once
// =============================================================================
// EDR Simulator - Detection Modules
// =============================================================================
// Implements all detection engines that simulate real EDR behavior:
//   1. Memory Scanner       - RWX pages, shellcode signatures, unbacked exec
//   2. NTDLL Integrity      - Hook detection via on-disk comparison
//   3. ETW Monitor          - EtwEventWrite/NtTraceEvent patch detection
//   4. AMSI Monitor         - AmsiScanBuffer/AmsiOpenSession patch detection
//   5. Thread Analyzer      - Suspicious threads, injection detection
//   6. Module Inspector     - Module stomping, unsigned modules
//   7. Syscall Detector     - Direct syscall stubs outside ntdll
//   8. Behavior Monitor     - Process behavior anomalies
//   9. Anti-Debug Detector  - PEB flags, HW breakpoints, timing
//  10. Call Stack Inspector - Stack frame validation
// =============================================================================

#ifndef EDR_DETECTIONS_HPP
#define EDR_DETECTIONS_HPP

#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <dbghelp.h>
#include <winternl.h>
#include <string>
#include <vector>
#include <map>
#include <set>
#include <cstdio>
#include <cstring>
#include <chrono>
#include <cmath>
#include <memory>

#include "telemetry.hpp"
#include "pe_utils.hpp"
#include "signature_checks.hpp"

#pragma comment(lib, "dbghelp.lib")
#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "ntdll.lib")

namespace EDR {

inline bool ListProcessModules(HANDLE hProcess, std::vector<HMODULE>& modules) {
    modules.resize(256);
    for (int attempt = 0; attempt < 4; ++attempt) {
        const auto capacity = static_cast<DWORD>(modules.size() * sizeof(HMODULE));
        DWORD required = 0;
        if (!EnumProcessModules(hProcess, modules.data(), capacity, &required)) {
            return false;
        }

        modules.resize(required / sizeof(HMODULE));
        if (required <= capacity) {
            return true;
        }
    }
    return false;
}

inline bool IsExecutableProtection(DWORD protection) {
    if ((protection & (PAGE_GUARD | PAGE_NOACCESS)) != 0) return false;
    switch (protection & 0xff) {
        case PAGE_EXECUTE:
        case PAGE_EXECUTE_READ:
        case PAGE_EXECUTE_READWRITE:
        case PAGE_EXECUTE_WRITECOPY:
            return true;
        default:
            return false;
    }
}

inline bool IsPrivateExecutableAddress(HANDLE process, uint64_t address,
                                       MEMORY_BASIC_INFORMATION* information = nullptr) {
    MEMORY_BASIC_INFORMATION mbi = {};
    if (address == 0 || VirtualQueryEx(process, reinterpret_cast<void*>(address),
            &mbi, sizeof(mbi)) != sizeof(mbi)) return false;
    if (information) *information = mbi;
    if (mbi.State != MEM_COMMIT || mbi.Type != MEM_PRIVATE ||
        !IsExecutableProtection(mbi.Protect)) return false;
    char mappedPath[MAX_PATH] = {};
    return GetMappedFileNameA(process, mbi.BaseAddress, mappedPath, MAX_PATH) == 0;
}

inline const char* RecognizeCodePatch(const uint8_t* bytes, size_t size) {
    if (!bytes || size == 0) return nullptr;
    if (bytes[0] == 0xc3) return "RET patch";
    if (size >= 3 && (bytes[0] == 0x31 || bytes[0] == 0x33) &&
        bytes[1] == 0xc0 && bytes[2] == 0xc3) return "zero return patch";
    if (size >= 6 && bytes[0] == 0xb8 && bytes[5] == 0xc3)
        return "forced 32-bit return patch";
    if (bytes[0] == 0xe9 || bytes[0] == 0xeb) return "relative jump hook";
    if (size >= 2 && bytes[0] == 0xff && bytes[1] == 0x25)
        return "indirect jump hook";
    if (size >= 12 && bytes[0] == 0x48 && bytes[1] == 0xb8 &&
        bytes[10] == 0xff && bytes[11] == 0xe0) return "absolute jump hook";
    return nullptr;
}

inline double ShannonEntropy(const uint8_t* bytes, size_t size) {
    if (!bytes || size == 0) return 0.0;
    size_t counts[256] = {};
    for (size_t i = 0; i < size; ++i) ++counts[bytes[i]];
    double entropy = 0.0;
    for (const auto count : counts) {
        if (!count) continue;
        const double probability = static_cast<double>(count) / size;
        entropy -= probability * std::log2(probability);
    }
    return entropy;
}

// ============================================================================
// Shellcode signature patterns for memory scanning
// ============================================================================
// Windows API hash pattern (common in shellcode loaders)
static const uint8_t SIG_API_HASH[] = {
    0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00  // mov rax, gs:[60h] (PEB access)
};
static const uint8_t MASK_API_HASH[] = {
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
};

// msfvenom x64 exec pattern
static const uint8_t SIG_MSF_EXEC[] = {
    0xFC, 0x48, 0x83, 0xE4, 0xF0   // cld; and rsp, -10h
};
static const uint8_t MASK_MSF_EXEC[] = {
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF
};

// ============================================================================
// MODULE 1: Memory Scanner
// ============================================================================
class MemoryScanner {
public:
    ModuleResult Scan(HANDLE hProcess, DWORD pid) {
        (void)pid;
        ModuleResult result("Memory Scanner");
        auto start = std::chrono::high_resolution_clock::now();
        std::set<uint64_t> classifiedRegions;

        ScanShellcodeSignatures(hProcess, classifiedRegions, result);
        ScanHighEntropyExecutable(hProcess, classifiedRegions, result);
        ScanRWXPages(hProcess, classifiedRegions, result);
        ScanUnbackedExecutable(hProcess, classifiedRegions, result);

        auto end = std::chrono::high_resolution_clock::now();
        result.ScanTimeMs = std::chrono::duration<double, std::milli>(end - start).count();
        return result;
    }

private:
    void ScanHighEntropyExecutable(HANDLE hProcess,
                                   const std::set<uint64_t>& classifiedRegions,
                                   ModuleResult& result) {
        ++result.ChecksRun;
        MEMORY_BASIC_INFORMATION mbi = {};
        uint8_t* address = nullptr;
        while (VirtualQueryEx(hProcess, address, &mbi, sizeof(mbi))) {
            const auto base = reinterpret_cast<uint64_t>(mbi.BaseAddress);
            if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE &&
                IsExecutableProtection(mbi.Protect) &&
                classifiedRegions.count(base) == 0) {
                const size_t sampleSize = (std::min)(static_cast<size_t>(mbi.RegionSize),
                    static_cast<size_t>(64 * 1024));
                if (sampleSize >= 4096) {
                    std::vector<uint8_t> sample(sampleSize);
                    SIZE_T bytesRead = 0;
                    if (ReadProcessMemory(hProcess, mbi.BaseAddress, sample.data(),
                            sample.size(), &bytesRead) && bytesRead >= 4096) {
                        const double entropy = ShannonEntropy(sample.data(), bytesRead);
                        if (entropy >= 7.50) {
                            char detail[320];
                            snprintf(detail, sizeof(detail),
                                "MEM-ENT-001: private executable region 0x%p has entropy "
                                "%.2f/8.00 over %zu bytes; encryption/packing is possible "
                                "but requires behavioral corroboration",
                                mbi.BaseAddress, entropy, static_cast<size_t>(bytesRead));
                            result.Alerts.emplace_back(Severity::MEDIUM,
                                DetectionCategory::ENCRYPTION_PAYLOAD,
                                "High-entropy private executable memory", detail, base);
                            ++result.DetectionsFound;
                        }
                    }
                }
            }
            address = static_cast<uint8_t*>(mbi.BaseAddress) + mbi.RegionSize;
        }
    }

    void ScanRWXPages(HANDLE hProcess, std::set<uint64_t>& classifiedRegions,
                      ModuleResult& result) {
        result.ChecksRun++;
        MEMORY_BASIC_INFORMATION mbi;
        uint8_t* addr = nullptr;
        while (VirtualQueryEx(hProcess, addr, &mbi, sizeof(mbi))) {
            if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE &&
                (mbi.Protect & 0xff) == PAGE_EXECUTE_READWRITE &&
                (mbi.Protect & PAGE_GUARD) == 0 &&
                classifiedRegions.count(reinterpret_cast<uint64_t>(mbi.BaseAddress)) == 0) {

                char detail[256];
                snprintf(detail, sizeof(detail),
                    "RWX page at 0x%p (Size: %zu bytes, Type: %s)",
                    mbi.BaseAddress, mbi.RegionSize,
                    (mbi.Type == MEM_PRIVATE) ? "PRIVATE" :
                    (mbi.Type == MEM_MAPPED) ? "MAPPED" : "IMAGE");

                result.Alerts.push_back(Alert(
                    Severity::HIGH,
                    DetectionCategory::MEMORY_RWX,
                    "Read-Write-Execute memory page detected",
                    detail,
                    (uint64_t)mbi.BaseAddress
                ));
                result.DetectionsFound++;
                classifiedRegions.insert(reinterpret_cast<uint64_t>(mbi.BaseAddress));
            }
            addr = (uint8_t*)mbi.BaseAddress + mbi.RegionSize;
        }
    }

    void ScanShellcodeSignatures(HANDLE hProcess,
                                 std::set<uint64_t>& classifiedRegions,
                                 ModuleResult& result) {
        result.ChecksRun++;
        MEMORY_BASIC_INFORMATION mbi;
        uint8_t* addr = nullptr;

        while (VirtualQueryEx(hProcess, addr, &mbi, sizeof(mbi))) {
            if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE &&
                IsExecutableProtection(mbi.Protect)) {
                char mappedPath[MAX_PATH] = {};
                if (GetMappedFileNameA(hProcess, mbi.BaseAddress,
                        mappedPath, MAX_PATH) != 0) {
                    addr = (uint8_t*)mbi.BaseAddress + mbi.RegionSize;
                    continue;
                }

                // Read the memory region
                size_t regionSize = mbi.RegionSize;
                if (regionSize > 64 * 1024) regionSize = 64 * 1024; // Cap at 64KB

                std::vector<uint8_t> buffer(regionSize);
                SIZE_T bytesRead;
                if (ReadProcessMemory(hProcess, mbi.BaseAddress,
                    buffer.data(), regionSize, &bytesRead)) {

                    // A short PEB access or stack-alignment sequence is common in
                    // legitimate code. Require both families in private executable
                    // memory before classifying the region as shellcode.
                    if (HasSignature(buffer.data(), bytesRead, SIG_MSF_EXEC,
                            MASK_MSF_EXEC, sizeof(SIG_MSF_EXEC)) &&
                        HasSignature(buffer.data(), bytesRead, SIG_API_HASH,
                            MASK_API_HASH, sizeof(SIG_API_HASH))) {
                        CheckSignature(buffer.data(), bytesRead,
                            SIG_MSF_EXEC, MASK_MSF_EXEC, sizeof(SIG_MSF_EXEC),
                            "Correlated shellcode prologue and PEB access pattern",
                            (uint64_t)mbi.BaseAddress, result);
                        classifiedRegions.insert(
                            reinterpret_cast<uint64_t>(mbi.BaseAddress));
                    }
                }
            }
            addr = (uint8_t*)mbi.BaseAddress + mbi.RegionSize;
        }
    }

    void ScanUnbackedExecutable(HANDLE hProcess,
                                const std::set<uint64_t>& classifiedRegions,
                                ModuleResult& result) {
        result.ChecksRun++;
        MEMORY_BASIC_INFORMATION mbi;
        uint8_t* addr = nullptr;
        int unbackedCount = 0;

        while (VirtualQueryEx(hProcess, addr, &mbi, sizeof(mbi))) {
            if (mbi.State == MEM_COMMIT &&
                mbi.Type == MEM_PRIVATE &&
                IsExecutableProtection(mbi.Protect) &&
                (mbi.Protect & 0xff) != PAGE_EXECUTE_READWRITE &&
                classifiedRegions.count(reinterpret_cast<uint64_t>(mbi.BaseAddress)) == 0) {

                char modName[MAX_PATH] = {0};
                if (GetMappedFileNameA(hProcess, mbi.BaseAddress,
                    modName, MAX_PATH) == 0) {

                    unbackedCount++;
                    if (unbackedCount <= 5) { // Limit alerts
                        char detail[256];
                        snprintf(detail, sizeof(detail),
                            "Unbacked executable at 0x%p (%zu bytes, Prot: 0x%lX)",
                            mbi.BaseAddress, mbi.RegionSize, mbi.Protect);

                        result.Alerts.push_back(Alert(
                            Severity::HIGH,
                            DetectionCategory::MEMORY_UNBACKED,
                            "Executable memory not backed by any file",
                            detail,
                            (uint64_t)mbi.BaseAddress
                        ));
                        result.DetectionsFound++;
                    }
                }
            }
            addr = (uint8_t*)mbi.BaseAddress + mbi.RegionSize;
        }
    }

    void CheckSignature(const uint8_t* data, size_t size,
                        const uint8_t* sig, const uint8_t* mask, size_t sigLen,
                        const char* sigName, uint64_t baseAddr,
                        ModuleResult& result) {
        if (!data || !sig || !mask || sigLen == 0 || size < sigLen) return;
        for (size_t i = 0; i <= size - sigLen; i++) {
            bool match = true;
            for (size_t j = 0; j < sigLen; j++) {
                if ((data[i + j] & mask[j]) != (sig[j] & mask[j])) {
                    match = false;
                    break;
                }
            }
            if (match) {
                char detail[256];
                snprintf(detail, sizeof(detail),
                    "Signature match at offset 0x%zX (absolute: 0x%llX)",
                    i, (unsigned long long)(baseAddr + i));

                result.Alerts.push_back(Alert(
                    Severity::CRITICAL,
                    DetectionCategory::MEMORY_SHELLCODE,
                    sigName,
                    detail,
                    baseAddr + i
                ));
                result.DetectionsFound++;
                return; // One match per signature per region
            }
        }
    }

    static bool HasSignature(const uint8_t* data, size_t size,
                             const uint8_t* sig, const uint8_t* mask,
                             size_t sigLen) {
        if (!data || !sig || !mask || sigLen == 0 || size < sigLen) return false;
        for (size_t i = 0; i <= size - sigLen; ++i) {
            bool match = true;
            for (size_t j = 0; j < sigLen; ++j) {
                if ((data[i + j] & mask[j]) != (sig[j] & mask[j])) {
                    match = false;
                    break;
                }
            }
            if (match) return true;
        }
        return false;
    }

};

// ============================================================================
// MODULE 2: NTDLL Integrity Checker
// ============================================================================
class NtdllIntegrityChecker {
public:
    ModuleResult Check(HANDLE hProcess) {
        ModuleResult result("NTDLL Integrity Checker");
        auto start = std::chrono::high_resolution_clock::now();

        // Get ntdll path
        char sysDir[MAX_PATH];
        GetSystemDirectoryA(sysDir, MAX_PATH);
        std::string ntdllPath = std::string(sysDir) + "\\ntdll.dll";

        // Read clean ntdll from disk
        auto diskBytes = ReadFileBytes(ntdllPath);
        if (diskBytes.empty()) {
            result.Diagnostics.push_back(
                "Could not read ntdll.dll from disk for comparison.");
            auto end = std::chrono::high_resolution_clock::now();
            result.ScanTimeMs = std::chrono::duration<double, std::milli>(end - start).count();
            return result;
        }

        auto diskPE = ParsePE(diskBytes.data(), diskBytes.size());
        if (!diskPE.Valid) {
            result.Diagnostics.push_back("The on-disk ntdll image is not a valid PE.");
            auto end = std::chrono::high_resolution_clock::now();
            result.ScanTimeMs = std::chrono::duration<double, std::milli>(end - start).count();
            return result;
        }

        // Find ntdll in target process
        HMODULE hNtdll = nullptr;
        std::vector<HMODULE> modules;
        if (ListProcessModules(hProcess, modules)) {
            for (HMODULE module : modules) {
                char modName[MAX_PATH];
                if (GetModuleFileNameExA(hProcess, module, modName, MAX_PATH)) {
                    std::string name(modName);
                    // Case insensitive check for ntdll.dll
                    for (auto& c : name) c = (char)tolower(c);
                    if (name.find("ntdll.dll") != std::string::npos) {
                        hNtdll = module;
                        break;
                    }
                }
            }
        }

        if (!hNtdll) {
            result.Diagnostics.push_back(
                "ntdll.dll is not available in the current module snapshot.");
            auto end = std::chrono::high_resolution_clock::now();
            result.ScanTimeMs = std::chrono::duration<double, std::milli>(end - start).count();
            return result;
        }

        // Get .text section info from disk PE
        const uint8_t* diskText;
        uint32_t textSize, textRVA;
        if (!GetTextSection(diskPE, diskBytes.data(), &diskText, &textSize, &textRVA)) {
            result.Diagnostics.push_back("The ntdll .text section is unavailable.");
            auto end = std::chrono::high_resolution_clock::now();
            result.ScanTimeMs = std::chrono::duration<double, std::milli>(end - start).count();
            return result;
        }

        // Read .text section from process memory
        uint8_t* memTextAddr = (uint8_t*)hNtdll + textRVA;
        std::vector<uint8_t> memText(textSize);
        SIZE_T bytesRead;
        if (!ReadProcessMemory(hProcess, memTextAddr, memText.data(), textSize, &bytesRead)) {
            result.Diagnostics.push_back("The in-memory ntdll .text section is unreadable.");
            auto end = std::chrono::high_resolution_clock::now();
            result.ScanTimeMs = std::chrono::duration<double, std::milli>(end - start).count();
            return result;
        }

        // Compare function prologues for key NT functions
        const char* criticalFuncs[] = {
            "NtAllocateVirtualMemory",
            "NtProtectVirtualMemory",
            "NtWriteVirtualMemory",
            "NtCreateThreadEx",
            "NtCreateSection",
            "NtMapViewOfSection",
            "NtQueueApcThread",
            "NtSetContextThread",
            "NtResumeThread",
            "NtOpenProcess",
            "NtCreateProcess",
            "NtReadVirtualMemory",
            "NtFreeVirtualMemory",
            "NtQueryInformationProcess",
            "NtCreateFile",
            "NtWriteFile",
            nullptr
        };

        for (int i = 0; criticalFuncs[i]; i++) {
            result.ChecksRun++;

            auto* exp = FindExport(diskPE, criticalFuncs[i]);
            if (!exp) continue;

            // Get offset within .text
            if (exp->RVA < textRVA || exp->RVA >= textRVA + textSize) continue;
            uint32_t funcOffset = exp->RVA - textRVA;

            // Compare first 16 bytes (function prologue)
            size_t cmpSize = 16;
            if (funcOffset + cmpSize > textSize) continue;

            uint32_t diskFuncOffset = RvaToOffset(diskPE, exp->RVA);
            if (diskFuncOffset + cmpSize > diskBytes.size()) continue;

            const uint8_t* diskFunc = diskBytes.data() + diskFuncOffset;
            const uint8_t* memFunc  = memText.data() + funcOffset;

            if (memcmp(diskFunc, memFunc, cmpSize) != 0) {
                const char* hookType = RecognizeCodePatch(memFunc, cmpSize);
                if (!hookType) {
                    result.Diagnostics.push_back(std::string(criticalFuncs[i]) +
                        " differs from the disk image, but no supported patch pattern "
                        "was confirmed.");
                    continue;
                }
                char detail[512];
                char diskHex[64] = {0}, memHex[64] = {0};

                for (size_t b = 0; b < 8; b++) {
                    snprintf(diskHex + b*3, 4, "%02X ", diskFunc[b]);
                    snprintf(memHex + b*3, 4, "%02X ", memFunc[b]);
                }

                snprintf(detail, sizeof(detail),
                    "HOOK-001: %s patched; disk: [%s] memory: [%s]",
                    criticalFuncs[i], diskHex, memHex);

                char hookDetail[768];
                snprintf(hookDetail, sizeof(hookDetail), "%s - Hook type: %s", detail, hookType);

                result.Alerts.push_back(Alert(
                    Severity::CRITICAL,
                    DetectionCategory::NTDLL_HOOK,
                    std::string("NTDLL function hooked: ") + criticalFuncs[i],
                    hookDetail,
                    (uint64_t)memTextAddr + funcOffset
                ));
                result.DetectionsFound++;
            }
        }

        // Full .text section diff (summary)
        result.ChecksRun++;
        int patchedBytes = 0;
        size_t compareSize = (bytesRead < textSize) ? bytesRead : textSize;
        uint32_t diskTextFileOffset = 0;
        for (auto& sec : diskPE.Sections) {
            if (strcmp(sec.Name, ".text") == 0) {
                diskTextFileOffset = sec.RawOffset;
                break;
            }
        }

        if (diskTextFileOffset > 0 && diskTextFileOffset + compareSize <= diskBytes.size()) {
            for (size_t i = 0; i < compareSize; i++) {
                if (memText[i] != diskBytes[diskTextFileOffset + i]) patchedBytes++;
            }
        }

        if (patchedBytes > 0) {
            char detail[256];
            snprintf(detail, sizeof(detail),
                "%d bytes differ in .text section (%zu bytes total, %.2f%% modified)",
                patchedBytes, compareSize, (float)patchedBytes / compareSize * 100);

            result.Diagnostics.push_back(std::string(
                "NTDLL .text differs from the disk reference: ") + detail +
                ". Only recognized function-entry patches are alerted.");
        }

        result.Diagnostics.push_back(
            "HOOK-002..HOOK-006 require real-time file, protection, write and object-manager "
            "telemetry; this snapshot scan does not fabricate those events.");

        auto end = std::chrono::high_resolution_clock::now();
        result.ScanTimeMs = std::chrono::duration<double, std::milli>(end - start).count();
        return result;
    }
};

// ============================================================================
// MODULE 3: ETW Monitor
// ============================================================================
class EtwMonitor {
public:
    ModuleResult Check(HANDLE hProcess) {
        ModuleResult result("ETW Monitor");
        auto start = std::chrono::high_resolution_clock::now();

        // Check EtwEventWrite
        CheckFunctionIntegrity(hProcess, "ntdll.dll", "EtwEventWrite",
            DetectionCategory::ETW_PATCH, result);

        // Check EtwEventRegister
        CheckFunctionIntegrity(hProcess, "ntdll.dll", "EtwEventRegister",
            DetectionCategory::ETW_PATCH, result);

        // Check NtTraceEvent
        CheckFunctionIntegrity(hProcess, "ntdll.dll", "NtTraceEvent",
            DetectionCategory::ETW_PATCH, result);

        // Check NtTraceControl
        CheckFunctionIntegrity(hProcess, "ntdll.dll", "NtTraceControl",
            DetectionCategory::ETW_PATCH, result);

        auto end = std::chrono::high_resolution_clock::now();
        result.ScanTimeMs = std::chrono::duration<double, std::milli>(end - start).count();
        return result;
    }

private:
    void CheckFunctionIntegrity(HANDLE hProcess, const char* moduleName,
                                 const char* funcName, DetectionCategory cat,
                                 ModuleResult& result) {
        result.ChecksRun++;

        // Get system directory for clean copy
        char sysDir[MAX_PATH];
        GetSystemDirectoryA(sysDir, MAX_PATH);
        std::string dllPath = std::string(sysDir) + "\\" + moduleName;

        auto diskBytes = ReadFileBytes(dllPath);
        if (diskBytes.empty()) return;

        auto diskPE = ParsePE(diskBytes.data(), diskBytes.size());
        if (!diskPE.Valid) return;

        auto* exp = FindExport(diskPE, funcName);
        if (!exp) return;

        // Find module in target process
        HMODULE hMod = nullptr;
        std::vector<HMODULE> modules;
        if (ListProcessModules(hProcess, modules)) {
            for (HMODULE module : modules) {
                char modPath[MAX_PATH];
                if (GetModuleFileNameExA(hProcess, module, modPath, MAX_PATH)) {
                    std::string name(modPath);
                    for (auto& c : name) c = (char)tolower(c);
                    if (name.find(moduleName) != std::string::npos) {
                        hMod = module;
                        break;
                    }
                }
            }
        }
        if (!hMod) return;

        // Read function bytes from memory
        uint8_t memBytes[32];
        SIZE_T bytesRead;
        void* funcAddr = (uint8_t*)hMod + exp->RVA;
        if (!ReadProcessMemory(hProcess, funcAddr, memBytes, sizeof(memBytes), &bytesRead))
            return;

        // Read function bytes from disk
        uint32_t diskOffset = RvaToOffset(diskPE, exp->RVA);
        if (diskOffset == 0 || diskOffset + 32 > diskBytes.size()) return;
        const uint8_t* diskFunc = diskBytes.data() + diskOffset;

        // Compare
        if (memcmp(diskFunc, memBytes, 16) != 0) {
            const char* patchType = RecognizeCodePatch(memBytes, 16);
            if (!patchType) {
                result.Diagnostics.push_back(std::string(funcName) +
                    " differs from the disk image, but no supported ETW patch "
                    "pattern was confirmed.");
                return;
            }
            char detail[512];
            char diskHex[64] = {0}, memHex[64] = {0};
            for (int b = 0; b < 8; b++) {
                snprintf(diskHex + b*3, 4, "%02X ", diskFunc[b]);
                snprintf(memHex + b*3, 4, "%02X ", memBytes[b]);
            }

            snprintf(detail, sizeof(detail),
                "ETW-INT-001: %s patched: %s | disk: [%s] memory: [%s]",
                funcName, patchType, diskHex, memHex);

            result.Alerts.push_back(Alert(
                Severity::CRITICAL, cat,
                std::string("ETW function patched: ") + funcName,
                detail,
                (uint64_t)funcAddr
            ));
            result.DetectionsFound++;
        }
    }
};

// ============================================================================
// MODULE 4: AMSI Monitor
// ============================================================================
class AmsiMonitor {
public:
    ModuleResult Check(HANDLE hProcess) {
        ModuleResult result("AMSI Monitor");
        auto start = std::chrono::high_resolution_clock::now();

        // Check if amsi.dll is loaded
        HMODULE hAmsi = nullptr;
        std::vector<HMODULE> modules;
        bool amsiLoaded = false;

        if (ListProcessModules(hProcess, modules)) {
            for (HMODULE module : modules) {
                char modPath[MAX_PATH];
                if (GetModuleFileNameExA(hProcess, module, modPath, MAX_PATH)) {
                    std::string name(modPath);
                    for (auto& c : name) c = (char)tolower(c);
                    if (name.find("amsi.dll") != std::string::npos) {
                        hAmsi = module;
                        amsiLoaded = true;
                        break;
                    }
                }
            }
        }

        result.ChecksRun++;
        if (!amsiLoaded) {
            // AMSI not loaded - this might be fine for non-.NET processes
            auto end = std::chrono::high_resolution_clock::now();
            result.ScanTimeMs = std::chrono::duration<double, std::milli>(end - start).count();
            return result;
        }

        // Check AmsiScanBuffer integrity
        CheckAmsiFunction(hProcess, hAmsi, "AmsiScanBuffer", result);
        CheckAmsiFunction(hProcess, hAmsi, "AmsiOpenSession", result);
        CheckAmsiFunction(hProcess, hAmsi, "AmsiScanString", result);
        CheckAmsiHardwareBreakpoints(hProcess, hAmsi, result);

        result.Diagnostics.push_back(
            "AMSI mutable .data is not compared: runtime state is not a reliable "
            "AmsiInitFailed indicator.");
        result.Diagnostics.push_back(
            "AMSI-003 and AMSI-005 require real-time page-protection and load/write "
            "timing telemetry; they are unavailable in a snapshot scan.");

        auto end = std::chrono::high_resolution_clock::now();
        result.ScanTimeMs = std::chrono::duration<double, std::milli>(end - start).count();
        return result;
    }

private:
    static const char* AmsiIntegrityId(const char* functionName) {
        if (strcmp(functionName, "AmsiScanBuffer") == 0) return "AMSI-001";
        if (strcmp(functionName, "AmsiOpenSession") == 0) return "AMSI-002";
        return "AMSI integrity";
    }

    void CheckAmsiFunction(HANDLE hProcess, HMODULE hAmsi,
                           const char* funcName, ModuleResult& result) {
        result.ChecksRun++;

        char sysDir[MAX_PATH];
        GetSystemDirectoryA(sysDir, MAX_PATH);
        std::string amsiPath = std::string(sysDir) + "\\amsi.dll";

        auto diskBytes = ReadFileBytes(amsiPath);
        if (diskBytes.empty()) return;

        auto diskPE = ParsePE(diskBytes.data(), diskBytes.size());
        if (!diskPE.Valid) return;

        auto* exp = FindExport(diskPE, funcName);
        if (!exp) return;

        // Read from process
        uint8_t memBytes[32];
        SIZE_T bytesRead;
        void* funcAddr = (uint8_t*)hAmsi + exp->RVA;
        if (!ReadProcessMemory(hProcess, funcAddr, memBytes, sizeof(memBytes), &bytesRead))
            return;

        // Read from disk
        uint32_t diskOffset = RvaToOffset(diskPE, exp->RVA);
        if (diskOffset == 0 || diskOffset + 32 > diskBytes.size()) return;
        const uint8_t* diskFunc = diskBytes.data() + diskOffset;

        if (memcmp(diskFunc, memBytes, 16) != 0) {
            const char* patchType = RecognizeCodePatch(memBytes, 16);
            if (!patchType) {
                result.Diagnostics.push_back(std::string(funcName) +
                    " differs from the disk image, but no supported AMSI patch "
                    "pattern was confirmed.");
                return;
            }
            char detail[512];
            char memHex[64] = {0};
            for (int b = 0; b < 8; b++) {
                snprintf(memHex + b*3, 4, "%02X ", memBytes[b]);
            }

            const uint8_t forcedInvalidArg[] = {0xB8, 0x57, 0x00, 0x07, 0x80, 0xC3};
            const bool knownPatch = memcmp(memBytes, forcedInvalidArg,
                sizeof(forcedInvalidArg)) == 0;
            snprintf(detail, sizeof(detail),
                "%s%s: %s patch: %s | bytes: [%s]",
                AmsiIntegrityId(funcName), knownPatch ? "/AMSI-004" : "",
                funcName, patchType, memHex);

            result.Alerts.push_back(Alert(
                Severity::CRITICAL,
                DetectionCategory::AMSI_PATCH,
                std::string("AMSI function patched: ") + funcName,
                detail,
                (uint64_t)funcAddr
            ));
            result.DetectionsFound++;
        }
    }

    void CheckAmsiHardwareBreakpoints(HANDLE hProcess, HMODULE hAmsi,
                                      ModuleResult& result) {
        char systemDirectory[MAX_PATH] = {};
        if (!GetSystemDirectoryA(systemDirectory, MAX_PATH)) return;
        const auto diskBytes = ReadFileBytes(std::string(systemDirectory) + "\\amsi.dll");
        if (diskBytes.empty()) return;
        const auto pe = ParsePE(diskBytes.data(), diskBytes.size());
        if (!pe.Valid) return;

        std::vector<uint64_t> protectedAddresses;
        for (const char* name : {"AmsiScanBuffer", "AmsiOpenSession", "AmsiScanString"}) {
            if (const auto* function = FindExport(pe, name)) {
                protectedAddresses.push_back(reinterpret_cast<uint64_t>(hAmsi) + function->RVA);
            }
        }
        if (protectedAddresses.empty()) return;

        ++result.ChecksRun;
        const DWORD pid = GetProcessId(hProcess);
        const HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (snapshot == INVALID_HANDLE_VALUE) return;
        THREADENTRY32 threadEntry = {};
        threadEntry.dwSize = sizeof(threadEntry);
        if (Thread32First(snapshot, &threadEntry)) {
            do {
                if (threadEntry.th32OwnerProcessID != pid) continue;
                if (pid == GetCurrentProcessId() &&
                    threadEntry.th32ThreadID == GetCurrentThreadId()) continue;
                HANDLE thread = OpenThread(THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME,
                    FALSE, threadEntry.th32ThreadID);
                if (!thread) continue;
                if (SuspendThread(thread) == static_cast<DWORD>(-1)) {
                    CloseHandle(thread);
                    continue;
                }
                CONTEXT context = {};
                context.ContextFlags = CONTEXT_DEBUG_REGISTERS;
                if (GetThreadContext(thread, &context)) {
                    const uint64_t registers[] = {context.Dr0, context.Dr1,
                        context.Dr2, context.Dr3};
                    for (const auto breakpoint : registers) {
                        if (!breakpoint || std::find(protectedAddresses.begin(),
                                protectedAddresses.end(), breakpoint) ==
                                protectedAddresses.end()) continue;
                        char detail[256];
                        snprintf(detail, sizeof(detail),
                            "AMSI-006: thread %lu has a hardware breakpoint on AMSI "
                            "function address 0x%llX", threadEntry.th32ThreadID,
                            static_cast<unsigned long long>(breakpoint));
                        result.Alerts.emplace_back(Severity::HIGH,
                            DetectionCategory::AMSI_PATCH,
                            "Hardware breakpoint targets an AMSI function", detail,
                            breakpoint, threadEntry.th32ThreadID);
                        ++result.DetectionsFound;
                    }
                }
                ResumeThread(thread);
                CloseHandle(thread);
            } while (Thread32Next(snapshot, &threadEntry));
        }
        CloseHandle(snapshot);
    }

};

// ============================================================================
// MODULE 5: Thread Analyzer
// ============================================================================
class ThreadAnalyzer {
public:
    ModuleResult Analyze(HANDLE hProcess, DWORD targetPid) {
        ModuleResult result("Thread Analyzer");
        auto start = std::chrono::high_resolution_clock::now();

        // Enumerate threads
        HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (hSnap == INVALID_HANDLE_VALUE) {
            auto end = std::chrono::high_resolution_clock::now();
            result.ScanTimeMs = std::chrono::duration<double, std::milli>(end - start).count();
            return result;
        }

        THREADENTRY32 te;
        te.dwSize = sizeof(te);
        if (Thread32First(hSnap, &te)) {
            do {
                if (te.th32OwnerProcessID != targetPid) continue;

                result.ChecksRun++;

                HANDLE hThread = OpenThread(
                    THREAD_QUERY_INFORMATION | THREAD_GET_CONTEXT,
                    FALSE, te.th32ThreadID);
                if (!hThread) continue;

                // Get thread start address
                typedef NTSTATUS (WINAPI *pNtQIT)(HANDLE, LONG, PVOID, ULONG, PULONG);
                static auto NtQueryInformationThread = (pNtQIT)GetProcAddress(
                    GetModuleHandleA("ntdll.dll"), "NtQueryInformationThread");

                if (NtQueryInformationThread) {
                    PVOID startAddr = nullptr;
                    ULONG retLen;
                    // ThreadQuerySetWin32StartAddress = 9
                    if (NtQueryInformationThread(hThread, (THREADINFOCLASS)9,
                        &startAddr, sizeof(startAddr), &retLen) == 0) {

                        uint64_t addr = (uint64_t)startAddr;

                        MEMORY_BASIC_INFORMATION memory = {};
                        if (IsPrivateExecutableAddress(hProcess, addr, &memory)) {
                            char detail[256];
                            snprintf(detail, sizeof(detail),
                                "INJ-005/SYSC-006: thread %lu start address 0x%llX is in private executable "
                                "memory (allocation 0x%p, protection 0x%lX)",
                                te.th32ThreadID, (unsigned long long)addr,
                                memory.AllocationBase, memory.Protect);

                            result.Alerts.push_back(Alert(
                                Severity::HIGH,
                                DetectionCategory::THREAD_SUSPICIOUS,
                                "Thread starts in unbacked private executable memory",
                                detail,
                                addr,
                                te.th32ThreadID
                            ));
                            result.DetectionsFound++;
                        }
                    }
                }

                // Check thread context for suspicious state
                CONTEXT ctx = {};
                ctx.ContextFlags = CONTEXT_ALL;
                if (GetThreadContext(hThread, &ctx)) {
                    result.ChecksRun++;

                    // Check for hardware breakpoints (anti-debug technique)
                    if (ctx.Dr0 || ctx.Dr1 || ctx.Dr2 || ctx.Dr3) {
                        char detail[256];
                        snprintf(detail, sizeof(detail),
                            "Thread %lu has hardware breakpoints: DR0=0x%llX DR1=0x%llX DR2=0x%llX DR3=0x%llX",
                            te.th32ThreadID,
                            (unsigned long long)ctx.Dr0, (unsigned long long)ctx.Dr1,
                            (unsigned long long)ctx.Dr2, (unsigned long long)ctx.Dr3);

                        result.Alerts.push_back(Alert(
                            Severity::INFO,
                            DetectionCategory::ANTIDEBUG_HWBP,
                            "Hardware breakpoints observed on a thread",
                            detail,
                            0, te.th32ThreadID
                        ));
                        result.DetectionsFound++;
                    }
                }

                CloseHandle(hThread);
            } while (Thread32Next(hSnap, &te));
        }
        CloseHandle(hSnap);

        auto end = std::chrono::high_resolution_clock::now();
        result.ScanTimeMs = std::chrono::duration<double, std::milli>(end - start).count();
        return result;
    }
};

// ============================================================================
// MODULE 6: Module Inspector
// ============================================================================
class ModuleInspector {
public:
    ModuleResult Inspect(HANDLE hProcess) {
        ModuleResult result("Module Inspector");
        auto start = std::chrono::high_resolution_clock::now();

        std::vector<HMODULE> modules;
        if (!ListProcessModules(hProcess, modules)) {
            result.Diagnostics.push_back("Could not enumerate the process modules.");
            auto end = std::chrono::high_resolution_clock::now();
            result.ScanTimeMs = std::chrono::duration<double, std::milli>(end - start).count();
            return result;
        }

        std::set<std::wstring> inspectedPaths;
        for (HMODULE module : modules) {
            std::wstring path(1024, L'\0');
            DWORD length = GetModuleFileNameExW(hProcess, module, path.data(),
                static_cast<DWORD>(path.size()));
            if (length >= path.size()) {
                path.resize(32768);
                length = GetModuleFileNameExW(hProcess, module, path.data(),
                    static_cast<DWORD>(path.size()));
            }
            if (length == 0 || length >= path.size()) {
                result.Diagnostics.push_back("A loaded module path could not be read.");
                continue;
            }
            path.resize(length);
            const auto modPath = ProcessNameToAnsi(path.c_str());
            if (inspectedPaths.insert(path).second) {
                RecordSignatureStatus(path, modPath, result);
            }

            MODULEINFO mi;
            if (!GetModuleInformation(hProcess, module, &mi, sizeof(mi))) continue;

            // Check for module stomping
            CheckModuleStomping(hProcess, module, modPath.c_str(), mi, result);
        }

        auto end = std::chrono::high_resolution_clock::now();
        result.ScanTimeMs = std::chrono::duration<double, std::milli>(end - start).count();
        return result;
    }

private:
    static void RecordSignatureStatus(const std::wstring& path, const std::string& displayPath,
                                      ModuleResult& result) {
        const auto signature = CheckModuleSignature(path);
        const auto detail = displayPath + " (Windows trust code " +
            std::to_string(signature.Error) + ")";
        switch (signature.Verdict) {
            case SignatureVerdict::Unavailable:
                result.Diagnostics.push_back("Signature verification unavailable: " + detail);
                return;
            case SignatureVerdict::Trusted:
                ++result.ChecksRun;
                return;
            case SignatureVerdict::Unsigned:
                result.Alerts.emplace_back(Severity::LOW, DetectionCategory::MODULE_UNSIGNED,
                    "No Authenticode signature found for a loaded module", detail);
                break;
            case SignatureVerdict::Untrusted:
                result.Alerts.emplace_back(Severity::MEDIUM,
                    DetectionCategory::MODULE_SIGNATURE_UNTRUSTED,
                    "Windows could not validate the loaded module signature", detail);
                break;
            case SignatureVerdict::FileMissing:
                result.Alerts.emplace_back(Severity::MEDIUM, DetectionCategory::MODULE_FILE_MISSING,
                    "Loaded module file could not be found on disk", detail);
                break;
        }
        ++result.ChecksRun;
        ++result.DetectionsFound;
    }

    void CheckModuleStomping(HANDLE hProcess, HMODULE hMod,
                              const char* modPath, MODULEINFO& mi,
                              ModuleResult& result) {
        result.ChecksRun++;

        // Read the on-disk version
        auto diskBytes = ReadFileBytes(modPath);
        if (diskBytes.empty()) return;

        auto diskPE = ParsePE(diskBytes.data(), diskBytes.size());
        if (!diskPE.Valid) return;

        // Compare .text section
        for (auto& sec : diskPE.Sections) {
            if (strcmp(sec.Name, ".text") != 0) continue;

            // Read section from disk
            if (sec.RawOffset + sec.RawSize > diskBytes.size()) continue;
            const uint8_t* diskText = diskBytes.data() + sec.RawOffset;

            // Read section from memory
            const size_t requested = (std::min)(
                static_cast<size_t>(sec.RawSize), static_cast<size_t>(sec.VirtualSize));
            if (requested == 0) continue;
            std::vector<uint8_t> memText(requested);
            SIZE_T bytesRead;
            void* memAddr = (uint8_t*)hMod + sec.VirtualAddress;

            if (!ReadProcessMemory(hProcess, memAddr, memText.data(),
                requested, &bytesRead)) continue;

            // Skip ntdll and other system DLLs (handled by NTDLL checker)
            std::string path(modPath);
            for (auto& c : path) c = (char)tolower(c);
            if (path.find("ntdll.dll") != std::string::npos) continue;
            if (path.find("amsi.dll") != std::string::npos) continue;

            // Compare
            size_t cmpSize = (std::min)(requested, static_cast<size_t>(bytesRead));
            std::set<uint32_t> relocatedBytes;
            for (const auto& relocation : diskPE.Relocations) {
                for (uint8_t offset = 0; offset < relocation.Size; ++offset) {
                    relocatedBytes.insert(relocation.RVA + offset);
                }
            }
            int diffBytes = 0;
            size_t currentRun = 0, longestRun = 0;
            for (size_t j = 0; j < cmpSize; j++) {
                const uint32_t rva = sec.VirtualAddress + static_cast<uint32_t>(j);
                if (relocatedBytes.count(rva) == 0 && diskText[j] != memText[j]) {
                    ++diffBytes;
                    longestRun = (std::max)(longestRun, ++currentRun);
                } else {
                    currentRun = 0;
                }
            }

            // If significant portion is different, it's likely module stomping
            if (diffBytes > 0) {
                float diffPct = (float)diffBytes / cmpSize * 100;

                if (diffPct > 10.0f && longestRun >= 32) {
                    char detail[512];
                    snprintf(detail, sizeof(detail),
                        "%s .text section: %d/%zu non-relocation bytes differ "
                        "(%.1f%%, longest run %zu) - likely module stomping",
                        modPath, diffBytes, cmpSize, diffPct, longestRun);

                    result.Alerts.push_back(Alert(
                        Severity::CRITICAL,
                        DetectionCategory::MODULE_STOMPING,
                        "Module stomping detected - .text section overwritten",
                        detail,
                        (uint64_t)memAddr
                    ));
                    result.DetectionsFound++;
                } else if (diffPct > 1.0f && longestRun >= 16) {
                    char detail[512];
                    snprintf(detail, sizeof(detail),
                        "%s .text section: %d/%zu non-relocation bytes differ "
                        "(%.1f%%, longest run %zu)",
                        modPath, diffBytes, cmpSize, diffPct, longestRun);

                    result.Alerts.push_back(Alert(
                        Severity::MEDIUM,
                        DetectionCategory::MODULE_STOMPING,
                        "Module .text section partially modified",
                        detail,
                        (uint64_t)memAddr
                    ));
                    result.DetectionsFound++;
                } else {
                    result.Diagnostics.push_back(std::string(modPath) +
                        " has isolated .text differences below the module-stomping "
                        "confidence threshold.");
                }
            }
            break; // Only check .text
        }
    }
};

// ============================================================================
// MODULE 7: Syscall Detector
// ============================================================================
class SyscallDetector {
public:
    ModuleResult Detect(HANDLE hProcess) {
        ModuleResult result("Syscall Detector");
        auto start = std::chrono::high_resolution_clock::now();

        // Get ntdll address range
        MODULEINFO ntdllInfo = {};
        std::vector<HMODULE> modules;

        if (ListProcessModules(hProcess, modules)) {
            for (HMODULE module : modules) {
                char modName[MAX_PATH];
                if (GetModuleFileNameExA(hProcess, module, modName, MAX_PATH)) {
                    std::string name(modName);
                    for (auto& c : name) c = (char)tolower(c);
                    if (name.find("ntdll.dll") != std::string::npos) {
                        GetModuleInformation(hProcess, module, &ntdllInfo, sizeof(ntdllInfo));
                        break;
                    }
                }
            }
        }

        uint64_t ntdllBase = (uint64_t)ntdllInfo.lpBaseOfDll;
        uint64_t ntdllEnd  = ntdllBase + ntdllInfo.SizeOfImage;

        // Scan all executable memory for syscall instructions
        MEMORY_BASIC_INFORMATION mbi;
        uint8_t* addr = nullptr;
        result.ChecksRun++;

        while (VirtualQueryEx(hProcess, addr, &mbi, sizeof(mbi))) {
            if (mbi.State == MEM_COMMIT &&
                IsExecutableProtection(mbi.Protect)) {

                uint64_t regionBase = (uint64_t)mbi.BaseAddress;
                uint64_t regionEnd  = regionBase + mbi.RegionSize;

                // Skip ntdll itself
                if (regionBase >= ntdllBase && regionEnd <= ntdllEnd) {
                    addr = (uint8_t*)mbi.BaseAddress + mbi.RegionSize;
                    continue;
                }

                // Skip win32u.dll and other legitimate syscall sources
                char modName[MAX_PATH] = {0};
                GetMappedFileNameA(hProcess, mbi.BaseAddress, modName, MAX_PATH);
                std::string modStr(modName);
                for (auto& c : modStr) c = (char)tolower(c);
                if (modStr.find("win32u") != std::string::npos ||
                    modStr.find("ntdll") != std::string::npos) {
                    addr = (uint8_t*)mbi.BaseAddress + mbi.RegionSize;
                    continue;
                }

                // Read and scan
                size_t scanSize = mbi.RegionSize;
                if (scanSize > 128 * 1024) scanSize = 128 * 1024;

                std::vector<uint8_t> buffer(scanSize);
                SIZE_T bytesRead;
                if (ReadProcessMemory(hProcess, mbi.BaseAddress,
                    buffer.data(), scanSize, &bytesRead)) {
                    size_t rawSyscalls = 0;
                    for (size_t cursor = 0; cursor + 1 < bytesRead; ++cursor) {
                        if (buffer[cursor] == 0x0f && buffer[cursor + 1] == 0x05)
                            ++rawSyscalls;
                    }
                    bool canonicalStubFound = false;
                    for (size_t j = 0; j + 10 < bytesRead; ++j) {
                        // Validate a complete x64 stub instead of flagging every
                        // incidental 0F 05 byte pair in executable code.
                        if (buffer[j] != 0x4c || buffer[j + 1] != 0x8b ||
                            buffer[j + 2] != 0xd1 || buffer[j + 3] != 0xb8) continue;
                        uint32_t serviceNumber = 0;
                        memcpy(&serviceNumber, buffer.data() + j + 4, sizeof(serviceNumber));
                        if (serviceNumber > 0x2000) continue;

                        size_t syscallOffset = std::string::npos;
                        const size_t searchEnd = (std::min)(bytesRead, j + 28);
                        for (size_t cursor = j + 8; cursor + 2 < searchEnd; ++cursor) {
                            if (buffer[cursor] == 0x0f && buffer[cursor + 1] == 0x05 &&
                                buffer[cursor + 2] == 0xc3) {
                                syscallOffset = cursor;
                                break;
                            }
                        }
                        if (syscallOffset == std::string::npos) continue;

                        canonicalStubFound = true;

                        char detail[320];
                        snprintf(detail, sizeof(detail),
                            "SYSC-005%s: canonical x64 syscall stub at 0x%llX "
                            "(SSN 0x%X, region: %s)",
                            (mbi.Type == MEM_PRIVATE &&
                             (mbi.Protect & 0xff) == PAGE_EXECUTE_READWRITE) ?
                                "/SYSC-002" : "",
                            (unsigned long long)(regionBase + j), serviceNumber,
                            modStr.empty() ? "private/unbacked" : modStr.c_str());
                        result.Alerts.push_back(Alert(
                            Severity::CRITICAL, DetectionCategory::SYSCALL_STUB,
                            "Canonical direct syscall stub found outside ntdll/win32u",
                            detail, regionBase + j));
                        ++result.DetectionsFound;
                        j = syscallOffset + 2;
                        if (result.DetectionsFound >= 10) break;
                    }
                    if (rawSyscalls > 0 && !canonicalStubFound &&
                        mbi.Type == MEM_PRIVATE) {
                        char detail[320];
                        snprintf(detail, sizeof(detail),
                            "SYSC-001: %zu raw syscall instruction%s in private "
                            "executable memory at 0x%llX; no canonical stub was "
                            "confirmed, so this remains contextual",
                            rawSyscalls, rawSyscalls > 1 ? "s" : "",
                            static_cast<unsigned long long>(regionBase));
                        result.Alerts.emplace_back(Severity::INFO,
                            DetectionCategory::SYSCALL_DIRECT,
                            "Raw syscall opcode outside ntdll requires corroboration",
                            detail, regionBase);
                        ++result.DetectionsFound;
                    }
                }
            }
            addr = (uint8_t*)mbi.BaseAddress + mbi.RegionSize;
        }

        result.Diagnostics.push_back(
            "SYSC-003 is not inferred from isolated integers: hardcoded values are not "
            "reliable SSNs without a decoded syscall stub. SYSC-004 requires a real stack "
            "unwind at syscall time. SYSC-006 is covered by the thread analyzer as INJ-005.");

        auto end = std::chrono::high_resolution_clock::now();
        result.ScanTimeMs = std::chrono::duration<double, std::milli>(end - start).count();
        return result;
    }
};

// ============================================================================
// MODULE 8: Behavior Monitor
// ============================================================================
class BehaviorMonitor {
public:
    ModuleResult Monitor(HANDLE hProcess, DWORD targetPid) {
        ModuleResult result("Behavior Monitor");
        auto start = std::chrono::high_resolution_clock::now();

        // Check process token privileges
        CheckTokenPrivileges(hProcess, result);

        // Check for child processes
        CheckChildProcesses(targetPid, result);

        auto end = std::chrono::high_resolution_clock::now();
        result.ScanTimeMs = std::chrono::duration<double, std::milli>(end - start).count();
        return result;
    }

private:
    void CheckTokenPrivileges(HANDLE hProcess, ModuleResult& result) {
        result.ChecksRun++;
        HANDLE hToken;
        if (OpenProcessToken(hProcess, TOKEN_QUERY, &hToken)) {
            TOKEN_ELEVATION elevation;
            DWORD size;
            if (GetTokenInformation(hToken, TokenElevation, &elevation,
                sizeof(elevation), &size)) {
                if (elevation.TokenIsElevated) {
                    result.Alerts.push_back(Alert(
                        Severity::INFO,
                        DetectionCategory::BEHAVIOR_SUSPICIOUS,
                        "Elevated process token observed",
                        "Elevation is contextual and is not malicious by itself"
                    ));
                    result.DetectionsFound++;
                }
            }
            CloseHandle(hToken);
        }
    }

    void CheckChildProcesses(DWORD targetPid, ModuleResult& result) {
        result.ChecksRun++;
        HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (hSnap == INVALID_HANDLE_VALUE) return;

        PROCESSENTRY32W pe = {};
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(hSnap, &pe)) {
            do {
                if (pe.th32ParentProcessID == targetPid) {
                    const auto childName = ProcessNameToAnsi(pe.szExeFile);
                    char detail[256];
                    snprintf(detail, sizeof(detail),
                        "Child process: %s (PID: %lu)",
                        childName.c_str(), pe.th32ProcessID);

                    result.Alerts.push_back(Alert(
                        Severity::INFO,
                        DetectionCategory::BEHAVIOR_SUSPICIOUS,
                        "Child process observed",
                        detail,
                        0, pe.th32ProcessID
                    ));
                    result.DetectionsFound++;
                }
            } while (Process32NextW(hSnap, &pe));
        }
        CloseHandle(hSnap);
    }
};

// ============================================================================
// MODULE 9: Anti-Debug Detector
// ============================================================================
class AntiDebugDetector {
public:
    ModuleResult Detect(HANDLE hProcess, DWORD targetPid) {
        (void)targetPid;
        ModuleResult result("Anti-Debug Detector");
        auto start = std::chrono::high_resolution_clock::now();

        CheckPEBDebugFlags(hProcess, result);
        CheckNtGlobalFlag(hProcess, result);
        CheckDebuggerStatus(hProcess, result);

        auto end = std::chrono::high_resolution_clock::now();
        result.ScanTimeMs = std::chrono::duration<double, std::milli>(end - start).count();
        return result;
    }

private:
    void CheckPEBDebugFlags(HANDLE hProcess, ModuleResult& result) {
        result.ChecksRun++;

        // Use NtQueryInformationProcess to get PEB address
        typedef NTSTATUS (WINAPI *pNtQIP)(HANDLE, PROCESSINFOCLASS, PVOID, ULONG, PULONG);
        static auto NtQueryInformationProcess = (pNtQIP)GetProcAddress(
            GetModuleHandleA("ntdll.dll"), "NtQueryInformationProcess");

        if (!NtQueryInformationProcess) return;

        PROCESS_BASIC_INFORMATION pbi = {};
        ULONG retLen;
        if (NtQueryInformationProcess(hProcess, ProcessBasicInformation,
            &pbi, sizeof(pbi), &retLen) != 0) return;

        // Read BeingDebugged flag from PEB
        uint8_t beingDebugged;
        SIZE_T bytesRead;
        // PEB.BeingDebugged is at offset 0x2
        void* pebAddr = (uint8_t*)pbi.PebBaseAddress + 0x2;
        if (ReadProcessMemory(hProcess, pebAddr, &beingDebugged, 1, &bytesRead)) {
            if (beingDebugged) {
                result.Alerts.push_back(Alert(
                    Severity::INFO,
                    DetectionCategory::ANTIDEBUG_PEB,
                    "PEB.BeingDebugged flag is set",
                    "Process is being debugged (PEB flag)"
                ));
                ++result.DetectionsFound;
            }
        }
    }

    void CheckNtGlobalFlag(HANDLE hProcess, ModuleResult& result) {
        result.ChecksRun++;

        typedef NTSTATUS (WINAPI *pNtQIP)(HANDLE, PROCESSINFOCLASS, PVOID, ULONG, PULONG);
        static auto NtQueryInformationProcess = (pNtQIP)GetProcAddress(
            GetModuleHandleA("ntdll.dll"), "NtQueryInformationProcess");
        if (!NtQueryInformationProcess) return;

        PROCESS_BASIC_INFORMATION pbi = {};
        ULONG retLen;
        if (NtQueryInformationProcess(hProcess, ProcessBasicInformation,
            &pbi, sizeof(pbi), &retLen) != 0) return;

        // NtGlobalFlag is at PEB offset 0xBC (x64)
        uint32_t ntGlobalFlag = 0;
        SIZE_T bytesRead;
        void* flagAddr = (uint8_t*)pbi.PebBaseAddress + 0xBC;
        if (ReadProcessMemory(hProcess, flagAddr, &ntGlobalFlag, sizeof(ntGlobalFlag), &bytesRead)) {
            // FLG_HEAP_ENABLE_TAIL_CHECK | FLG_HEAP_ENABLE_FREE_CHECK | FLG_HEAP_VALIDATE_PARAMETERS
            // = 0x70 when debugger attached
            if (ntGlobalFlag & 0x70) {
                result.Alerts.push_back(Alert(
                    Severity::INFO,
                    DetectionCategory::ANTIDEBUG_PEB,
                    "Heap debug flags observed in NtGlobalFlag",
                    "This indicates a debugging environment, not anti-debug behavior by itself"
                ));
                result.DetectionsFound++;
            }
        }
    }

    void CheckDebuggerStatus(HANDLE hProcess, ModuleResult& result) {
        BOOL attached = FALSE;
        if (!CheckRemoteDebuggerPresent(hProcess, &attached)) {
            result.Diagnostics.push_back("Debugger status unavailable (Win32 " +
                std::to_string(GetLastError()) + ").");
            return;
        }
        ++result.ChecksRun;
        if (attached) {
            result.Alerts.emplace_back(Severity::INFO, DetectionCategory::DEBUGGER_PRESENT,
                "Windows reports an attached debugger");
            ++result.DetectionsFound;
        }
    }
};

// ============================================================================
// MODULE 10: Call Stack Inspector
// ============================================================================
class CallStackInspector {
public:
    ModuleResult Inspect(HANDLE hProcess, DWORD targetPid) {
        ModuleResult result("Call Stack Inspector");
        auto start = std::chrono::high_resolution_clock::now();
        SymSetOptions(SYMOPT_DEFERRED_LOADS | SYMOPT_FAIL_CRITICAL_ERRORS |
            SYMOPT_UNDNAME);
        const bool symbolsInitialized = SymInitialize(hProcess, nullptr, TRUE) == TRUE;
        if (!symbolsInitialized) {
            result.Diagnostics.push_back("DbgHelp symbol initialization unavailable (Win32 " +
                std::to_string(GetLastError()) + "); stack addresses are still validated.");
        }

        // Inspect suspended thread contexts. Raw stack slots are deliberately not
        // treated as frames: doing so confuses ordinary data with return addresses.
        HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (hSnap == INVALID_HANDLE_VALUE) {
            if (symbolsInitialized) SymCleanup(hProcess);
            auto end = std::chrono::high_resolution_clock::now();
            result.ScanTimeMs = std::chrono::duration<double, std::milli>(end - start).count();
            return result;
        }

        THREADENTRY32 te;
        te.dwSize = sizeof(te);
        if (Thread32First(hSnap, &te)) {
            do {
                if (te.th32OwnerProcessID != targetPid ||
                    te.th32ThreadID == GetCurrentThreadId()) continue;
                result.ChecksRun++;

                HANDLE hThread = OpenThread(
                    THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME |
                    THREAD_QUERY_INFORMATION,
                    FALSE, te.th32ThreadID);
                if (!hThread) continue;

                // Balance a successful suspension even if analysis throws.
                if (SuspendThread(hThread) == static_cast<DWORD>(-1)) {
                    CloseHandle(hThread);
                    continue;
                }
                const auto resumeAndClose = [](HANDLE thread) {
                    ResumeThread(thread);
                    CloseHandle(thread);
                };
                const std::unique_ptr<void, decltype(resumeAndClose)> suspendedThread(
                    hThread, resumeAndClose);

                CONTEXT ctx = {};
                ctx.ContextFlags = CONTEXT_FULL;
                if (GetThreadContext(hThread, &ctx)) {
                    STACKFRAME64 frame = {};
                    frame.AddrPC.Offset = ctx.Rip;
                    frame.AddrPC.Mode = AddrModeFlat;
                    frame.AddrStack.Offset = ctx.Rsp;
                    frame.AddrStack.Mode = AddrModeFlat;
                    frame.AddrFrame.Offset = ctx.Rbp;
                    frame.AddrFrame.Mode = AddrModeFlat;
                    std::set<uint64_t> reportedAllocations;
                    for (unsigned frameIndex = 0; frameIndex < 32; ++frameIndex) {
                        const uint64_t programCounter = frame.AddrPC.Offset;
                        if (!programCounter) break;
                        MEMORY_BASIC_INFORMATION memory = {};
                        if (IsPrivateExecutableAddress(hProcess, programCounter, &memory)) {
                            const auto allocation = reinterpret_cast<uint64_t>(
                                memory.AllocationBase);
                            if (reportedAllocations.insert(allocation).second) {
                                char detail[384];
                                snprintf(detail, sizeof(detail),
                                    "STACK-001: thread %lu frame #%u PC=0x%llX is in "
                                    "private executable memory (allocation 0x%p, "
                                    "protection 0x%lX)", te.th32ThreadID, frameIndex,
                                    static_cast<unsigned long long>(programCounter),
                                    memory.AllocationBase, memory.Protect);
                                result.Alerts.emplace_back(Severity::HIGH,
                                    DetectionCategory::CALLSTACK_UNBACKED,
                                    "Unbacked executable frame in a walked call stack",
                                    detail, programCounter, te.th32ThreadID);
                                ++result.DetectionsFound;
                            }
                        }
                        if (!StackWalk64(IMAGE_FILE_MACHINE_AMD64, hProcess, hThread,
                                &frame, &ctx, nullptr, SymFunctionTableAccess64,
                                SymGetModuleBase64, nullptr)) break;
                    }
                }

            } while (Thread32Next(hSnap, &te));
        }
        CloseHandle(hSnap);
        if (symbolsInitialized) SymCleanup(hProcess);

        auto end = std::chrono::high_resolution_clock::now();
        result.ScanTimeMs = std::chrono::duration<double, std::milli>(end - start).count();
        return result;
    }
};

} // namespace EDR

#endif // EDR_DETECTIONS_HPP
