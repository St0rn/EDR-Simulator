#pragma once

#include <windows.h>
#include <bcrypt.h>
#include <algorithm>
#include <cctype>
#include <fstream>
#include <iterator>
#include <map>
#include <sstream>
#include <string>
#include <vector>

#include "pe_utils.hpp"
#include "signature_checks.hpp"
#include "telemetry.hpp"

#pragma comment(lib, "bcrypt.lib")

namespace EDR {

inline std::wstring ToWide(const std::string& value) {
    const int count = MultiByteToWideChar(CP_ACP, 0, value.c_str(), -1, nullptr, 0);
    if (count <= 1) return {};
    std::wstring result(static_cast<size_t>(count), L'\0');
    MultiByteToWideChar(CP_ACP, 0, value.c_str(), -1, result.data(), count);
    result.pop_back();
    return result;
}

inline std::string Lower(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return value;
}

inline bool Sha256(const std::vector<uint8_t>& data, std::string& hex) {
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    DWORD objectSize = 0, received = 0;
    if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0 ||
        BCryptGetProperty(algorithm, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objectSize),
            sizeof(objectSize), &received, 0) < 0) {
        if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0);
        return false;
    }
    std::vector<UCHAR> object(objectSize), digest(32);
    bool ok = BCryptCreateHash(algorithm, &hash, object.data(), objectSize, nullptr, 0, 0) >= 0 &&
        BCryptHashData(hash, const_cast<PUCHAR>(data.data()), static_cast<ULONG>(data.size()), 0) >= 0 &&
        BCryptFinishHash(hash, digest.data(), static_cast<ULONG>(digest.size()), 0) >= 0;
    if (hash) BCryptDestroyHash(hash);
    BCryptCloseAlgorithmProvider(algorithm, 0);
    if (!ok) return false;
    constexpr char digits[] = "0123456789abcdef";
    hex.clear();
    for (UCHAR byte : digest) { hex.push_back(digits[byte >> 4]); hex.push_back(digits[byte & 15]); }
    return true;
}

class FileScanner {
public:
    ModuleResult Scan(const std::string& path, const std::string& rulesPath,
                      DWORD& fileError) const {
        ModuleResult result("Antivirus statique");
        fileError = ERROR_SUCCESS;
        HANDLE handle = CreateFileA(path.c_str(), GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
        if (handle == INVALID_HANDLE_VALUE) {
            fileError = GetLastError();
            result.Diagnostics.push_back("Fichier inaccessible (Win32 " +
                std::to_string(fileError) + "): " + path);
            return result;
        }
        CloseHandle(handle);

        const auto data = ReadFileBytes(path);
        if (data.empty()) {
            fileError = GetLastError() ? GetLastError() : ERROR_HANDLE_EOF;
            result.Diagnostics.push_back("Fichier vide, trop volumineux ou lecture incomplete (Win32 " +
                std::to_string(fileError) + ").");
            return result;
        }

        ++result.ChecksRun;
        std::string digest;
        if (!Sha256(data, digest)) result.Diagnostics.push_back("Calcul SHA-256 indisponible.");
        else result.Diagnostics.push_back("SHA-256: " + digest);

        ++result.ChecksRun;
        const auto pe = ParsePE(data.data(), data.size());
        const bool mz = data.size() >= 2 && data[0] == 'M' && data[1] == 'Z';
        const auto lowerPath = Lower(path);
        const bool executableExtension = lowerPath.size() >= 4 &&
            (lowerPath.compare(lowerPath.size() - 4, 4, ".exe") == 0 ||
             lowerPath.compare(lowerPath.size() - 4, 4, ".dll") == 0);
        if (!pe.Valid) {
            const std::string reason = mz ? "PE tronque ou structure incoherente" : "contenu non PE";
            result.Alerts.emplace_back(Severity::MEDIUM, DetectionCategory::FILE_PE_ANOMALY,
                "Structure PE invalide", reason);
        }
        if (executableExtension != (mz && pe.Valid)) {
            result.Alerts.emplace_back(Severity::MEDIUM,
                DetectionCategory::FILE_EXTENSION_MISMATCH,
                "Extension et contenu incompatibles", path);
        }

        if (pe.Valid) {
            CheckAmsiBypassIndicators(data, pe, result);
            CheckSuspiciousStrings(data, pe, result);
        } else {
            result.Diagnostics.push_back(
                "Indicateurs statiques ignores: la structure PE n'est pas exploitable.");
        }

        ++result.ChecksRun;
        const auto signature = CheckModuleSignature(ToWide(path));
        if (signature.Verdict == SignatureVerdict::Untrusted) {
            result.Alerts.emplace_back(Severity::HIGH,
                DetectionCategory::FILE_SIGNATURE_UNTRUSTED,
                "Signature Authenticode invalide ou non approuvee",
                std::string(SignatureFailureReason(signature.Error)) +
                    " (WinTrust " + std::to_string(signature.Error) +
                    "). Ce verdict est distinct de l'absence de signature.");
        } else if (signature.Verdict == SignatureVerdict::Unsigned) {
            result.Alerts.emplace_back(Severity::LOW, DetectionCategory::FILE_PE_ANOMALY,
                "Fichier sans signature Authenticode",
                "Aucune signature numerique Authenticode n'a ete trouvee. "
                "Cette absence ne constitue pas, a elle seule, une preuve de malveillance. "
                "Fichier: " + path);
        } else if (signature.Verdict == SignatureVerdict::Trusted) {
            result.Diagnostics.push_back(
                "Signature Authenticode valide. Ce controle ne garantit pas, a lui seul, "
                "que le fichier est fiable ou inoffensif.");
        } else if (signature.Verdict == SignatureVerdict::Unavailable ||
                   signature.Verdict == SignatureVerdict::FileMissing) {
            result.Diagnostics.push_back("Controle Authenticode indisponible (WinTrust " +
                std::to_string(signature.Error) + ").");
        }

        if (!rulesPath.empty()) CheckRules(data, digest, rulesPath, result);
        result.DetectionsFound = static_cast<int>(result.Alerts.size());
        return result;
    }

private:
    static size_t FindTextOffset(const std::vector<uint8_t>& data,
                                 const std::string& text) {
        const auto equalAscii = [](uint8_t left, char right) {
            return std::tolower(static_cast<unsigned char>(left)) ==
                std::tolower(static_cast<unsigned char>(right));
        };
        const auto ascii = std::search(data.begin(), data.end(), text.begin(), text.end(),
            equalAscii);
        size_t best = ascii == data.end() ? std::string::npos :
            static_cast<size_t>(std::distance(data.begin(), ascii));

        std::vector<uint8_t> utf16;
        utf16.reserve(text.size() * 2);
        for (unsigned char c : text) { utf16.push_back(c); utf16.push_back(0); }
        const auto equalUtf16 = [](uint8_t left, uint8_t right) {
            return right == 0 ? left == 0 :
                std::tolower(static_cast<unsigned char>(left)) ==
                std::tolower(static_cast<unsigned char>(right));
        };
        const auto wide = std::search(data.begin(), data.end(), utf16.begin(), utf16.end(),
            equalUtf16);
        if (wide != data.end()) {
            const auto offset = static_cast<size_t>(std::distance(data.begin(), wide));
            best = best == std::string::npos ? offset : (std::min)(best, offset);
        }
        return best;
    }

    static bool ApiNameMatches(const std::string& actual, const std::string& expected) {
        const auto candidate = Lower(actual), wanted = Lower(expected);
        return candidate == wanted || candidate == wanted + "a" || candidate == wanted + "w";
    }

    static std::optional<size_t> FindImportedApi(const PEInfo& pe,
                                                 const std::string& name) {
        for (const auto& imported : pe.Imports) {
            if (ApiNameMatches(imported.Name, name)) return imported.FileOffset;
        }
        return std::nullopt;
    }

    static std::optional<size_t> FindImportedDll(const PEInfo& pe,
                                                 const std::string& name) {
        const auto wanted = Lower(name);
        for (const auto& imported : pe.Imports) {
            if (Lower(imported.Dll) == wanted) return imported.DllFileOffset;
        }
        return std::nullopt;
    }

    static bool RequiresImport(const std::string& value) {
        static const char* names[] = {
            "VirtualAlloc", "VirtualAllocEx", "VirtualProtect", "VirtualProtectEx",
            "NtAllocateVirtualMemory", "NtProtectVirtualMemory", "WriteProcessMemory",
            "NtWriteVirtualMemory", "CreateRemoteThread", "NtCreateThreadEx",
            "RtlCreateUserThread", "QueueUserAPC", "SetThreadContext", "OpenProcess",
            "LoadLibrary", "GetProcAddress", "WinHttpOpen", "InternetOpen",
            "URLDownloadToFile", "CreateService", "MiniDumpWriteDump",
            "LsaUnprotectMemory", "IsDebuggerPresent", "CheckRemoteDebuggerPresent",
            "NtQueryInformationProcess"
        };
        return std::any_of(std::begin(names), std::end(names), [&](const char* name) {
            return value == name;
        });
    }

    static void CheckSuspiciousStrings(const std::vector<uint8_t>& data,
                                       const PEInfo& pe, ModuleResult& result) {
        ++result.ChecksRun;
        struct StringRule {
            const char* Id;
            const char* Value;
            DetectionCategory Category;
            const char* Description;
        };
        static constexpr StringRule rules[] = {
            {"STR-001", "VirtualAlloc", DetectionCategory::FILE_SUSPICIOUS_API, "API d'allocation memoire"},
            {"STR-001", "VirtualAllocEx", DetectionCategory::FILE_SUSPICIOUS_API, "API d'allocation memoire distante"},
            {"STR-001", "VirtualProtect", DetectionCategory::FILE_SUSPICIOUS_API, "API de modification des protections memoire"},
            {"STR-001", "VirtualProtectEx", DetectionCategory::FILE_SUSPICIOUS_API, "API de protection memoire distante"},
            {"STR-001", "NtAllocateVirtualMemory", DetectionCategory::FILE_SUSPICIOUS_API, "API native d'allocation memoire"},
            {"STR-001", "NtProtectVirtualMemory", DetectionCategory::FILE_SUSPICIOUS_API, "API native de protection memoire"},
            {"STR-001", "WriteProcessMemory", DetectionCategory::FILE_SUSPICIOUS_API, "Ecriture dans un processus distant"},
            {"STR-001", "NtWriteVirtualMemory", DetectionCategory::FILE_SUSPICIOUS_API, "Ecriture native dans un processus distant"},
            {"STR-001", "CreateRemoteThread", DetectionCategory::FILE_SUSPICIOUS_API, "Creation de thread distant"},
            {"STR-001", "NtCreateThreadEx", DetectionCategory::FILE_SUSPICIOUS_API, "Creation native de thread"},
            {"STR-001", "RtlCreateUserThread", DetectionCategory::FILE_SUSPICIOUS_API, "Creation de thread utilisateur"},
            {"STR-001", "QueueUserAPC", DetectionCategory::FILE_SUSPICIOUS_API, "Mise en file d'un APC"},
            {"STR-001", "SetThreadContext", DetectionCategory::FILE_SUSPICIOUS_API, "Modification du contexte d'un thread"},
            {"STR-001", "OpenProcess", DetectionCategory::FILE_SUSPICIOUS_API, "Ouverture d'un processus"},
            {"STR-001", "LoadLibrary", DetectionCategory::FILE_SUSPICIOUS_API, "Chargement dynamique de bibliotheque"},
            {"STR-001", "GetProcAddress", DetectionCategory::FILE_SUSPICIOUS_API, "Resolution dynamique d'API"},
            {"STR-001", "WinHttpOpen", DetectionCategory::FILE_SUSPICIOUS_API, "Client HTTP Windows"},
            {"STR-001", "InternetOpen", DetectionCategory::FILE_SUSPICIOUS_API, "Client WinINet"},
            {"STR-001", "URLDownloadToFile", DetectionCategory::FILE_SUSPICIOUS_API, "Telechargement de fichier"},
            {"STR-003", "amsi.dll", DetectionCategory::FILE_SUSPICIOUS_DLL, "Reference a la bibliotheque AMSI"},
            {"STR-002", "powershell.exe", DetectionCategory::FILE_SUSPICIOUS_COMMAND, "Interpreteur PowerShell"},
            {"STR-002", "cmd.exe", DetectionCategory::FILE_SUSPICIOUS_COMMAND, "Interpreteur de commandes"},
            {"STR-002", "rundll32.exe", DetectionCategory::FILE_SUSPICIOUS_COMMAND, "Binaire Windows proxy rundll32"},
            {"STR-002", "regsvr32.exe", DetectionCategory::FILE_SUSPICIOUS_COMMAND, "Binaire Windows proxy regsvr32"},
            {"STR-002", "mshta.exe", DetectionCategory::FILE_SUSPICIOUS_COMMAND, "Hote Microsoft HTML"},
            {"STR-002", "wscript.exe", DetectionCategory::FILE_SUSPICIOUS_COMMAND, "Hote Windows Script"},
            {"STR-002", "certutil.exe", DetectionCategory::FILE_SUSPICIOUS_COMMAND, "Outil de certificat et transfert"},
            {"STR-004", "CurrentVersion\\Run", DetectionCategory::FILE_PERSISTENCE_INDICATOR, "Cle Run de demarrage automatique"},
            {"STR-004", "schtasks", DetectionCategory::FILE_PERSISTENCE_INDICATOR, "Tache planifiee"},
            {"STR-004", "CreateService", DetectionCategory::FILE_PERSISTENCE_INDICATOR, "Creation de service"},
            {"STR-005", "lsass.exe", DetectionCategory::FILE_CREDENTIAL_INDICATOR, "Processus LSASS"},
            {"STR-005", "MiniDumpWriteDump", DetectionCategory::FILE_CREDENTIAL_INDICATOR, "Creation d'un minidump"},
            {"STR-005", "LsaUnprotectMemory", DetectionCategory::FILE_CREDENTIAL_INDICATOR, "Dechiffrement de secrets LSA"},
            {"STR-005", "sekurlsa", DetectionCategory::FILE_CREDENTIAL_INDICATOR, "Marqueur de collecte d'identifiants"},
            {"STR-006", "IsDebuggerPresent", DetectionCategory::FILE_ANTI_ANALYSIS_INDICATOR, "Detection de debogueur"},
            {"STR-006", "CheckRemoteDebuggerPresent", DetectionCategory::FILE_ANTI_ANALYSIS_INDICATOR, "Detection de debogueur distant"},
            {"STR-006", "NtQueryInformationProcess", DetectionCategory::FILE_ANTI_ANALYSIS_INDICATOR, "Interrogation native du processus"},
            {"STR-006", "VMware", DetectionCategory::FILE_ANTI_ANALYSIS_INDICATOR, "Marqueur de machine virtuelle"},
            {"STR-006", "VirtualBox", DetectionCategory::FILE_ANTI_ANALYSIS_INDICATOR, "Marqueur de machine virtuelle"}
        };
        std::map<std::string, size_t> observed;
        for (const auto& rule : rules) {
            const std::string value(rule.Value);
            std::optional<size_t> importedOffset;
            bool imported = false;
            if (rule.Category == DetectionCategory::FILE_SUSPICIOUS_DLL) {
                importedOffset = FindImportedDll(pe, value);
                imported = true;
            } else if (RequiresImport(value)) {
                importedOffset = FindImportedApi(pe, value);
                imported = true;
            }
            const size_t offset = imported ?
                importedOffset.value_or(std::string::npos) : FindTextOffset(data, value);
            if (offset == std::string::npos) continue;
            observed.emplace(value, offset);
            char detail[512];
            snprintf(detail, sizeof(detail),
                "%s: %s \"%s\" at file offset 0x%zX (%s). "
                "Cet indicateur contextuel doit etre corrobore.",
                rule.Id, imported ? "import" : "string", rule.Value,
                offset, rule.Description);
            result.Alerts.emplace_back(Severity::INFO,
                rule.Category, "Indicateur statique sensible observe", detail);
        }

        const auto has = [&observed](const char* value) {
            return observed.find(value) != observed.end();
        };
        const bool memory = has("VirtualAlloc") || has("VirtualAllocEx") ||
            has("NtAllocateVirtualMemory");
        const bool write = has("WriteProcessMemory") || has("NtWriteVirtualMemory");
        const bool remoteExecution = has("CreateRemoteThread") || has("NtCreateThreadEx") ||
            has("RtlCreateUserThread") || has("QueueUserAPC") || has("SetThreadContext");
        if (memory && write && remoteExecution) {
            result.Alerts.emplace_back(Severity::MEDIUM,
                DetectionCategory::FILE_INJECTION_CAPABILITY,
                "Combinaison d'API compatible avec une injection de processus",
                "CAP-001: allocation + ecriture distante + execution distante. "
                "Cette combinaison augmente la confiance sans prouver une injection executee.");
        }
        if (has("lsass.exe") && has("MiniDumpWriteDump")) {
            result.Alerts.emplace_back(Severity::MEDIUM,
                DetectionCategory::FILE_CREDENTIAL_DUMPING_CAPABILITY,
                "Combinaison compatible avec une collecte d'identifiants",
                "CAP-002: cible LSASS + creation de minidump. "
                "Une validation dynamique reste necessaire.");
        }
    }

    static bool ContainsBytes(const std::vector<uint8_t>& data,
                              const std::vector<uint8_t>& pattern) {
        return !pattern.empty() &&
            std::search(data.begin(), data.end(), pattern.begin(), pattern.end()) != data.end();
    }

    static bool ContainsText(const std::vector<uint8_t>& data, const std::string& text) {
        const std::vector<uint8_t> ascii(text.begin(), text.end());
        if (ContainsBytes(data, ascii)) return true;
        std::vector<uint8_t> utf16;
        utf16.reserve(text.size() * 2);
        for (unsigned char c : text) { utf16.push_back(c); utf16.push_back(0); }
        return ContainsBytes(data, utf16);
    }

    static void CheckAmsiBypassIndicators(const std::vector<uint8_t>& data,
                                          const PEInfo& pe, ModuleResult& result) {
        ++result.ChecksRun;
        const bool reflectionBypass = pe.IsManaged && ContainsText(data, "AmsiUtils") &&
            ContainsText(data, "amsiInitFailed");
        const bool amsiFunction = ContainsText(data, "AmsiScanBuffer") ||
            ContainsText(data, "AmsiOpenSession");
        const bool knownPatch =
            ContainsBytes(data, {0xB8, 0x57, 0x00, 0x07, 0x80, 0xC3}) ||
            ContainsBytes(data, {0xB8, 0x00, 0x00, 0x00, 0x00, 0xC3});
        const bool changesProtection = FindImportedApi(pe, "VirtualProtect").has_value() ||
            FindImportedApi(pe, "VirtualProtectEx").has_value() ||
            FindImportedApi(pe, "NtProtectVirtualMemory").has_value();
        const bool resolvesAmsi = FindImportedApi(pe, "GetProcAddress").has_value() &&
            (FindImportedApi(pe, "LoadLibrary").has_value() ||
             FindImportedDll(pe, "amsi.dll").has_value());
        if (!reflectionBypass &&
            !(amsiFunction && knownPatch && changesProtection && resolvesAmsi)) return;

        result.Alerts.emplace_back(Severity::HIGH,
            DetectionCategory::FILE_AMSI_BYPASS_INDICATOR,
            "Indicateurs statiques de contournement AMSI",
            reflectionBypass ? "AmsiUtils + amsiInitFailed" :
                "Fonction AMSI + sequence de patch connue");
    }

    static bool DecodeHex(const std::string& text, std::vector<uint8_t>& bytes) {
        if (text.empty() || text.size() % 2) return false;
        auto value = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            return c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
        };
        for (size_t i = 0; i < text.size(); i += 2) {
            const int high = value(text[i]), low = value(text[i + 1]);
            if (high < 0 || low < 0) return false;
            bytes.push_back(static_cast<uint8_t>((high << 4) | low));
        }
        return true;
    }

    static void CheckRules(const std::vector<uint8_t>& data, const std::string& digest,
                           const std::string& path, ModuleResult& result) {
        std::ifstream rules(path);
        if (!rules) {
            result.Diagnostics.push_back("Regles locales inaccessibles: " + path);
            return;
        }
        ++result.ChecksRun;
        std::string line;
        unsigned lineNumber = 0;
        while (std::getline(rules, line)) {
            ++lineNumber;
            if (line.empty() || line[0] == '#') continue;
            const auto space = line.find_first_of(" \t");
            const std::string token = line.substr(0, space);
            const auto labelStart = space == std::string::npos ? std::string::npos :
                line.find_first_not_of(" \t", space);
            const std::string label = labelStart == std::string::npos ?
                ("regle " + std::to_string(lineNumber)) : line.substr(labelStart);
            if (token.rfind("sha256:", 0) == 0 && Lower(token.substr(7)) == digest) {
                result.Alerts.emplace_back(Severity::CRITICAL, DetectionCategory::FILE_IOC_MATCH,
                    "Correspondance SHA-256 locale", digest + " (" + label + ")");
            } else if (token.rfind("hex:", 0) == 0) {
                std::vector<uint8_t> pattern;
                if (!DecodeHex(token.substr(4), pattern)) {
                    result.Diagnostics.push_back("Regle hex invalide ligne " + std::to_string(lineNumber) + ".");
                } else if (std::search(data.begin(), data.end(), pattern.begin(), pattern.end()) != data.end()) {
                    result.Alerts.emplace_back(Severity::CRITICAL,
                        DetectionCategory::FILE_SIGNATURE_MATCH,
                        "Correspondance de signature locale", label);
                }
            }
        }
    }
};

} // namespace EDR
