#pragma once
// =============================================================================
// EDR Simulator - PE Parsing Utilities
// =============================================================================
// Provides portable PE (Portable Executable) parsing for comparing on-disk
// DLLs with in-memory versions. Used for hook detection and integrity checks.
// =============================================================================

#ifndef EDR_PE_UTILS_HPP
#define EDR_PE_UTILS_HPP

#include <windows.h>
#include <algorithm>
#include <cstddef>
#include <cstring>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <vector>
#include <cstdint>

namespace EDR {

struct SectionInfo {
    char     Name[9];
    uint32_t VirtualAddress;
    uint32_t VirtualSize;
    uint32_t RawOffset;
    uint32_t RawSize;
    uint32_t Characteristics;
};

struct ExportEntry {
    std::string Name;
    uint32_t    RVA;
    uint16_t    Ordinal;
};

struct PEInfo {
    bool                      Valid;
    bool                      Is64Bit;
    uint32_t                  ImageBase;
    uint64_t                  ImageBase64;
    uint32_t                  SizeOfImage;
    uint32_t                  EntryPoint;
    std::vector<SectionInfo>  Sections;
    std::vector<ExportEntry>  Exports;
};

struct FileRange {
    size_t Offset;
    size_t Size;
};

inline std::optional<FileRange> FindRawRange(const PEInfo& pe, uint32_t rva) {
    for (const auto& section : pe.Sections) {
        if (rva >= section.VirtualAddress) {
            const size_t delta = rva - section.VirtualAddress;
            if (delta < section.RawSize) {
                return FileRange{static_cast<size_t>(section.RawOffset) + delta,
                                 section.RawSize - delta};
            }
        }
    }
    return std::nullopt;
}

template <typename T>
inline bool ReadFileField(const uint8_t* data, size_t size, size_t offset, T& out) {
    if (offset > size || sizeof(T) > size - offset) return false;
    std::memcpy(&out, data + offset, sizeof(T));
    return true;
}

template <typename Header>
inline bool ReadOptionalHeader(const uint8_t* data, size_t size, PEInfo& info,
                               IMAGE_DATA_DIRECTORY& exportDirectory) {
    constexpr auto directoryOffset = offsetof(Header, DataDirectory);
    if (size < directoryOffset) return false;

    Header header = {};
    std::memcpy(&header, data, (std::min)(size, sizeof(header)));
    info.ImageBase = static_cast<uint32_t>(header.ImageBase);
    info.ImageBase64 = header.ImageBase;
    info.SizeOfImage = header.SizeOfImage;
    info.EntryPoint = header.AddressOfEntryPoint;
    if (header.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXPORT &&
        size >= directoryOffset + sizeof(IMAGE_DATA_DIRECTORY)) {
        exportDirectory = header.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    }
    return true;
}

inline void ReadPEExports(const uint8_t* data, PEInfo& info,
                          const IMAGE_DATA_DIRECTORY& directory) {
    const auto exportRange = FindRawRange(info, directory.VirtualAddress);
    if (directory.VirtualAddress == 0 || !exportRange ||
        directory.Size < sizeof(IMAGE_EXPORT_DIRECTORY)) return;

    IMAGE_EXPORT_DIRECTORY table = {};
    if (!ReadFileField(data + exportRange->Offset, exportRange->Size, 0, table)) return;

    const auto names = FindRawRange(info, table.AddressOfNames);
    const auto ordinals = FindRawRange(info, table.AddressOfNameOrdinals);
    const auto functions = FindRawRange(info, table.AddressOfFunctions);
    if (!names || !ordinals || !functions ||
        table.NumberOfNames > names->Size / sizeof(uint32_t) ||
        table.NumberOfNames > ordinals->Size / sizeof(uint16_t) ||
        table.NumberOfFunctions > functions->Size / sizeof(uint32_t)) return;

    const auto count = (std::min)(static_cast<size_t>(table.NumberOfNames), size_t{4096});
    for (size_t index = 0; index < count; ++index) {
        uint32_t nameRva = 0, functionRva = 0;
        uint16_t ordinal = 0;
        ReadFileField(data + ordinals->Offset, ordinals->Size, index * sizeof(ordinal), ordinal);
        if (ordinal >= table.NumberOfFunctions) continue;

        ReadFileField(data + functions->Offset, functions->Size, ordinal * sizeof(functionRva), functionRva);
        if (functionRva == 0 || (functionRva >= directory.VirtualAddress &&
            functionRva - directory.VirtualAddress < directory.Size)) continue;

        ReadFileField(data + names->Offset, names->Size, index * sizeof(nameRva), nameRva);
        const auto nameRange = FindRawRange(info, nameRva);
        if (!nameRange) continue;

        const auto* name = reinterpret_cast<const char*>(data + nameRange->Offset);
        const auto* end = static_cast<const char*>(std::memchr(name, '\0', nameRange->Size));
        if (!end || end == name) continue;

        info.Exports.push_back({std::string(name, end), functionRva, ordinal});
    }
}

// Parse PE headers from raw file bytes.
inline PEInfo ParsePE(const uint8_t* data, size_t size) {
    PEInfo info = {};
    IMAGE_DOS_HEADER dos = {};
    if (!data || !ReadFileField(data, size, 0, dos) ||
        dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew < 0) return info;

    const auto ntOffset = static_cast<size_t>(dos.e_lfanew);
    DWORD signature = 0;
    if (!ReadFileField(data, size, ntOffset, signature) || signature != IMAGE_NT_SIGNATURE) return info;

    const auto fileHeaderOffset = ntOffset + sizeof(signature);
    IMAGE_FILE_HEADER fileHeader = {};
    if (!ReadFileField(data, size, fileHeaderOffset, fileHeader)) return info;
    const auto optionalOffset = fileHeaderOffset + sizeof(fileHeader);
    const auto optionalSize = static_cast<size_t>(fileHeader.SizeOfOptionalHeader);
    if (optionalSize > size - optionalOffset) return info;

    WORD magic = 0;
    if (!ReadFileField(data + optionalOffset, optionalSize, 0, magic)) return info;
    IMAGE_DATA_DIRECTORY exportDirectory = {};
    if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        info.Is64Bit = true;
        if (!ReadOptionalHeader<IMAGE_OPTIONAL_HEADER64>(
            data + optionalOffset, optionalSize, info, exportDirectory)) return {};
    } else if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        if (!ReadOptionalHeader<IMAGE_OPTIONAL_HEADER32>(
            data + optionalOffset, optionalSize, info, exportDirectory)) return {};
    } else {
        return {};
    }

    const auto sectionsOffset = optionalOffset + optionalSize;
    if (fileHeader.NumberOfSections > (size - sectionsOffset) / sizeof(IMAGE_SECTION_HEADER)) return {};
    for (size_t index = 0; index < fileHeader.NumberOfSections; ++index) {
        IMAGE_SECTION_HEADER header = {};
        ReadFileField(data, size, sectionsOffset + index * sizeof(header), header);

        const auto rawOffset = static_cast<size_t>(header.PointerToRawData);
        if (header.SizeOfRawData != 0 &&
            (rawOffset > size || header.SizeOfRawData > size - rawOffset)) return {};

        SectionInfo section = {};
        std::memcpy(section.Name, header.Name, sizeof(header.Name));
        section.VirtualAddress = header.VirtualAddress;
        section.VirtualSize = header.Misc.VirtualSize;
        section.RawOffset = header.PointerToRawData;
        section.RawSize = header.SizeOfRawData;
        section.Characteristics = header.Characteristics;
        info.Sections.push_back(section);
    }

    ReadPEExports(data, info, exportDirectory);
    info.Valid = true;
    return info;
}

inline std::vector<uint8_t> ReadFileBytes(const std::string& path) {
    HANDLE handle = CreateFileA(path.c_str(), GENERIC_READ, FILE_SHARE_READ,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (handle == INVALID_HANDLE_VALUE) return {};
    const std::unique_ptr<void, decltype(&CloseHandle)> file(handle, &CloseHandle);

    LARGE_INTEGER size = {};
    if (!GetFileSizeEx(handle, &size) || size.QuadPart <= 0 ||
        size.QuadPart > (std::numeric_limits<DWORD>::max)()) return {};

    const auto expected = static_cast<DWORD>(size.QuadPart);
    std::vector<uint8_t> data(expected);
    DWORD bytesRead = 0;
    if (!ReadFile(handle, data.data(), expected, &bytesRead, nullptr) ||
        bytesRead != expected) return {};
    return data;
}

// Get the .text section from a PE
inline bool GetTextSection(const PEInfo& pe, const uint8_t* data,
                           const uint8_t** outData, uint32_t* outSize,
                           uint32_t* outRVA) {
    for (auto& sec : pe.Sections) {
        if (sec.RawSize != 0 && strcmp(sec.Name, ".text") == 0) {
            *outData = data + sec.RawOffset;
            *outSize = sec.RawSize;
            *outRVA  = sec.VirtualAddress;
            return true;
        }
    }
    return false;
}

// Find export by name
inline const ExportEntry* FindExport(const PEInfo& pe, const char* name) {
    for (auto& exp : pe.Exports) {
        if (exp.Name == name) return &exp;
    }
    return nullptr;
}

// Convert an RVA backed by bytes in the file to its raw offset.
inline uint32_t RvaToOffset(const PEInfo& pe, uint32_t rva) {
    const auto range = FindRawRange(pe, rva);
    if (!range || range->Offset > (std::numeric_limits<uint32_t>::max)()) return 0;
    return static_cast<uint32_t>(range->Offset);
}

} // namespace EDR

#endif // EDR_PE_UTILS_HPP
