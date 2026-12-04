#pragma once

#include <windows.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>
#include <memory>
#include <string>
#include <vector>

#pragma comment(lib, "wintrust.lib")

namespace EDR {

enum class SignatureVerdict { Trusted, Unsigned, Untrusted, FileMissing, Unavailable };

struct SignatureResult {
    SignatureVerdict Verdict;
    LONG Error = 0;
};

inline const char* SignatureFailureReason(LONG status) {
    switch (status) {
        case TRUST_E_BAD_DIGEST:
            return "signature invalide ou contenu altere";
        case CERT_E_REVOKED:
            return "certificat de signature revoque";
        case CERT_E_EXPIRED:
            return "certificat de signature expire";
        case TRUST_E_EXPLICIT_DISTRUST:
            return "signataire explicitement non approuve";
        case TRUST_E_SUBJECT_NOT_TRUSTED:
            return "signature ou signataire non approuve";
        case CERT_E_UNTRUSTEDROOT:
            return "racine de certification non approuvee";
        case CERT_E_CHAINING:
            return "chaine de certification incomplete";
        default:
            return "echec de validation Authenticode";
    }
}

inline SignatureResult TrustVerdict(LONG status) {
    switch (status) {
        case ERROR_SUCCESS:
            return {SignatureVerdict::Trusted};
        case TRUST_E_NOSIGNATURE:
            return {SignatureVerdict::Unsigned, status};
        case TRUST_E_BAD_DIGEST:
        case TRUST_E_EXPLICIT_DISTRUST:
        case TRUST_E_SUBJECT_NOT_TRUSTED:
        case CERT_E_EXPIRED:
        case CERT_E_REVOKED:
        case CERT_E_UNTRUSTEDROOT:
        case CERT_E_CHAINING:
            return {SignatureVerdict::Untrusted, status};
        default:
            return {SignatureVerdict::Unavailable, status};
    }
}

inline SignatureResult VerifyAuthenticode(WINTRUST_DATA& trust) {
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    trust.cbStruct = sizeof(trust);
    trust.dwUIChoice = WTD_UI_NONE;
    trust.fdwRevocationChecks = WTD_REVOKE_NONE;
    trust.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;
    trust.dwStateAction = WTD_STATEACTION_VERIFY;
    const LONG status = WinVerifyTrust(nullptr, &action, &trust);
    trust.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &action, &trust);
    return TrustVerdict(status);
}

inline SignatureResult CheckSignatureCatalog(const std::wstring& path, HANDLE file,
                                             const wchar_t* algorithm) {
    using AcquireContext = BOOL (WINAPI*)(HCATADMIN*, const GUID*, LPCWSTR,
                                          PCCERT_STRONG_SIGN_PARA, DWORD);
    using CalculateHash = BOOL (WINAPI*)(HCATADMIN, HANDLE, DWORD*, BYTE*, DWORD);
    using EnumerateCatalog = HCATINFO (WINAPI*)(HCATADMIN, BYTE*, DWORD, DWORD, HCATINFO*);
    using CatalogInformation = BOOL (WINAPI*)(HCATINFO, CATALOG_INFO*, DWORD);
    using ReleaseCatalog = BOOL (WINAPI*)(HCATADMIN, HCATINFO, DWORD);
    using ReleaseContext = BOOL (WINAPI*)(HCATADMIN, DWORD);
    const HMODULE library = GetModuleHandleW(L"wintrust.dll");
    if (!library) return {SignatureVerdict::Unavailable};

    static const auto acquireContext = reinterpret_cast<AcquireContext>(
        GetProcAddress(library, "CryptCATAdminAcquireContext2"));
    static const auto calculateHash = reinterpret_cast<CalculateHash>(
        GetProcAddress(library, "CryptCATAdminCalcHashFromFileHandle2"));
    static const auto enumerate = reinterpret_cast<EnumerateCatalog>(
        GetProcAddress(library, "CryptCATAdminEnumCatalogFromHash"));
    static const auto readCatalog = reinterpret_cast<CatalogInformation>(
        GetProcAddress(library, "CryptCATCatalogInfoFromContext"));
    static const auto closeCatalog = reinterpret_cast<ReleaseCatalog>(
        GetProcAddress(library, "CryptCATAdminReleaseCatalogContext"));
    static const auto closeContext = reinterpret_cast<ReleaseContext>(
        GetProcAddress(library, "CryptCATAdminReleaseContext"));
    if (!acquireContext || !calculateHash || !enumerate || !readCatalog ||
        !closeCatalog || !closeContext) {
        return {SignatureVerdict::Unavailable};
    }

    const GUID subsystem = DRIVER_ACTION_VERIFY;
    HCATADMIN context = nullptr;
    if (!acquireContext(&context, &subsystem, algorithm, nullptr, 0)) {
        return {SignatureVerdict::Unavailable, static_cast<LONG>(GetLastError())};
    }
    const auto releaseContext = [](HCATADMIN value) { closeContext(value, 0); };
    const std::unique_ptr<void, decltype(releaseContext)> admin(context, releaseContext);

    LARGE_INTEGER start = {};
    DWORD hashSize = 0;
    if (!SetFilePointerEx(file, start, nullptr, FILE_BEGIN) ||
        !calculateHash(context, file, &hashSize, nullptr, 0) || hashSize == 0) {
        return {SignatureVerdict::Unavailable, static_cast<LONG>(GetLastError())};
    }
    std::vector<BYTE> hash(hashSize);
    if (!SetFilePointerEx(file, start, nullptr, FILE_BEGIN) ||
        !calculateHash(context, file, &hashSize, hash.data(), 0) ||
        hashSize == 0 || hashSize > hash.size()) {
        return {SignatureVerdict::Unavailable, static_cast<LONG>(GetLastError())};
    }

    SetLastError(ERROR_SUCCESS);
    HCATINFO catalog = enumerate(context, hash.data(), hashSize, 0, nullptr);
    if (!catalog) {
        const DWORD error = GetLastError();
        if (error == ERROR_SUCCESS || error == ERROR_NOT_FOUND || error == ERROR_NO_MORE_ITEMS) {
            return {SignatureVerdict::Unsigned};
        }
        return {SignatureVerdict::Unavailable, static_cast<LONG>(error)};
    }
    const auto releaseCatalog = [context](HCATINFO value) {
        closeCatalog(context, value, 0);
    };
    const std::unique_ptr<void, decltype(releaseCatalog)> member(catalog, releaseCatalog);

    CATALOG_INFO catalogInfo = {};
    catalogInfo.cbStruct = sizeof(catalogInfo);
    if (!readCatalog(catalog, &catalogInfo, 0)) {
        return {SignatureVerdict::Unavailable, static_cast<LONG>(GetLastError())};
    }

    constexpr wchar_t hex[] = L"0123456789ABCDEF";
    std::wstring tag;
    for (DWORD i = 0; i < hashSize; ++i) {
        tag.push_back(hex[hash[i] >> 4]);
        tag.push_back(hex[hash[i] & 15]);
    }

    WINTRUST_CATALOG_INFO memberInfo = {};
    memberInfo.cbStruct = sizeof(memberInfo);
    memberInfo.pcwszCatalogFilePath = catalogInfo.wszCatalogFile;
    memberInfo.pcwszMemberTag = tag.c_str();
    memberInfo.pcwszMemberFilePath = path.c_str();
    memberInfo.hMemberFile = file;
    memberInfo.pbCalculatedFileHash = hash.data();
    memberInfo.cbCalculatedFileHash = hashSize;
    memberInfo.hCatAdmin = context;
    WINTRUST_DATA trust = {};
    trust.dwUnionChoice = WTD_CHOICE_CATALOG;
    trust.pCatalog = &memberInfo;
    return VerifyAuthenticode(trust);
}

inline SignatureResult CheckModuleSignature(const std::wstring& path) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE |
        FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        const DWORD error = GetLastError();
        if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) {
            return {SignatureVerdict::FileMissing, static_cast<LONG>(error)};
        }
        return {SignatureVerdict::Unavailable, static_cast<LONG>(error)};
    }
    const std::unique_ptr<void, decltype(&CloseHandle)> openedFile(file, &CloseHandle);

    WINTRUST_FILE_INFO fileInfo = {};
    fileInfo.cbStruct = sizeof(fileInfo);
    fileInfo.pcwszFilePath = path.c_str();
    fileInfo.hFile = file;
    WINTRUST_DATA trust = {};
    trust.dwUnionChoice = WTD_CHOICE_FILE;
    trust.pFile = &fileInfo;
    const auto embedded = VerifyAuthenticode(trust);
    if (embedded.Verdict != SignatureVerdict::Unsigned) return embedded;

    const auto sha256 = CheckSignatureCatalog(path, file, L"SHA256");
    if (sha256.Verdict == SignatureVerdict::Trusted) return sha256;
    const auto sha1 = CheckSignatureCatalog(path, file, L"SHA1");
    if (sha1.Verdict == SignatureVerdict::Trusted) return sha1;

    if (sha256.Verdict == SignatureVerdict::Untrusted) return sha256;
    if (sha1.Verdict == SignatureVerdict::Untrusted) return sha1;
    if (sha256.Verdict == SignatureVerdict::Unavailable) return sha256;
    if (sha1.Verdict == SignatureVerdict::Unavailable) return sha1;
    return embedded;
}

} // namespace EDR
