#pragma once

#include <windows.h>
#include <bcrypt.h>
#include <algorithm>
#include <cctype>
#include <fstream>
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

        CheckAmsiBypassIndicators(data, result);

        ++result.ChecksRun;
        const auto signature = CheckModuleSignature(ToWide(path));
        if (signature.Verdict == SignatureVerdict::Untrusted) {
            result.Alerts.emplace_back(Severity::HIGH,
                DetectionCategory::FILE_SIGNATURE_UNTRUSTED,
                "Signature Authenticode non approuvee", "WinTrust " + std::to_string(signature.Error));
        } else if (signature.Verdict == SignatureVerdict::Unsigned) {
            result.Alerts.emplace_back(Severity::LOW, DetectionCategory::FILE_PE_ANOMALY,
                "Fichier sans signature Authenticode", path);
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
                                          ModuleResult& result) {
        ++result.ChecksRun;
        const bool reflectionBypass = ContainsText(data, "AmsiUtils") &&
            ContainsText(data, "amsiInitFailed");
        const bool amsiFunction = ContainsText(data, "AmsiScanBuffer") ||
            ContainsText(data, "AmsiOpenSession");
        const bool knownPatch =
            ContainsBytes(data, {0xB8, 0x57, 0x00, 0x07, 0x80, 0xC3}) ||
            ContainsBytes(data, {0xB8, 0x00, 0x00, 0x00, 0x00, 0xC3});
        if (!reflectionBypass && !(amsiFunction && knownPatch)) return;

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
