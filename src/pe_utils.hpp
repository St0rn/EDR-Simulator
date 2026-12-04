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

struct ImportEntry {
    std::string Dll;
    std::string Name;
    size_t      FileOffset;
    size_t      DllFileOffset;
};

struct RelocationEntry {
    uint32_t RVA;
    uint8_t  Size;
};

struct PEInfo {
    bool                      Valid;
    bool                      Is64Bit;
    bool                      IsManaged;
    uint32_t                  ImageBase;
    uint64_t                  ImageBase64;
    uint32_t                  SizeOfImage;
    uint32_t                  EntryPoint;
    std::vector<SectionInfo>  Sections;
    std::vector<ExportEntry>  Exports;
    std::vector<ImportEntry>  Imports;
    std::vector<RelocationEntry> Relocations;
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
                               IMAGE_DATA_DIRECTORY& exportDirectory,
                               IMAGE_DATA_DIRECTORY& importDirectory,
                               IMAGE_DATA_DIRECTORY& relocationDirectory) {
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
    if (header.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_IMPORT &&
        size >= directoryOffset +
            (IMAGE_DIRECTORY_ENTRY_IMPORT + 1) * sizeof(IMAGE_DATA_DIRECTORY)) {
        importDirectory = header.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    }
    if (header.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_BASERELOC &&
        size >= directoryOffset +
            (IMAGE_DIRECTORY_ENTRY_BASERELOC + 1) * sizeof(IMAGE_DATA_DIRECTORY)) {
        relocationDirectory = header.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    }
    if (header.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR &&
        size >= directoryOffset +
            (IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR + 1) * sizeof(IMAGE_DATA_DIRECTORY)) {
        const auto& clr = header.DataDirectory[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR];
        info.IsManaged = clr.VirtualAddress != 0 && clr.Size != 0;
    }
    return true;
}

inline std::optional<std::string> ReadCStringAtRva(const uint8_t* data,
                                                   const PEInfo& info,
                                                   uint32_t rva,
                                                   size_t skip = 0) {
    const auto range = FindRawRange(info, rva);
    if (!range || skip >= range->Size) return std::nullopt;
    const auto* begin = reinterpret_cast<const char*>(data + range->Offset + skip);
    const auto available = range->Size - skip;
    const auto* end = static_cast<const char*>(std::memchr(begin, '\0', available));
    if (!end || end == begin) return std::nullopt;
    return std::string(begin, end);
}

inline void ReadPEImports(const uint8_t* data, PEInfo& info,
                          const IMAGE_DATA_DIRECTORY& directory) {
    const auto range = FindRawRange(info, directory.VirtualAddress);
    if (directory.VirtualAddress == 0 || !range) return;
    const size_t descriptorLimit = (std::min)(
        range->Size / sizeof(IMAGE_IMPORT_DESCRIPTOR), size_t{4096});
    for (size_t index = 0; index < descriptorLimit; ++index) {
        IMAGE_IMPORT_DESCRIPTOR descriptor = {};
        if (!ReadFileField(data + range->Offset, range->Size,
                index * sizeof(descriptor), descriptor)) break;
        if (descriptor.Name == 0 && descriptor.FirstThunk == 0 &&
            descriptor.OriginalFirstThunk == 0) break;
        const auto dll = ReadCStringAtRva(data, info, descriptor.Name);
        if (!dll) continue;
        const auto dllRange = FindRawRange(info, descriptor.Name);

        const uint32_t thunkRva = descriptor.OriginalFirstThunk != 0 ?
            descriptor.OriginalFirstThunk : descriptor.FirstThunk;
        const auto thunkRange = FindRawRange(info, thunkRva);
        if (!thunkRange) continue;
        const size_t thunkSize = info.Is64Bit ? sizeof(uint64_t) : sizeof(uint32_t);
        const size_t thunkLimit = (std::min)(thunkRange->Size / thunkSize, size_t{16384});
        for (size_t thunkIndex = 0; thunkIndex < thunkLimit; ++thunkIndex) {
            uint64_t value = 0;
            if (info.Is64Bit) {
                if (!ReadFileField(data + thunkRange->Offset, thunkRange->Size,
                        thunkIndex * thunkSize, value)) break;
                if (value == 0) break;
                if ((value & IMAGE_ORDINAL_FLAG64) != 0) continue;
            } else {
                uint32_t value32 = 0;
                if (!ReadFileField(data + thunkRange->Offset, thunkRange->Size,
                        thunkIndex * thunkSize, value32)) break;
                if (value32 == 0) break;
                if ((value32 & IMAGE_ORDINAL_FLAG32) != 0) continue;
                value = value32;
            }
            if (value > (std::numeric_limits<uint32_t>::max)()) continue;
            const auto name = ReadCStringAtRva(
                data, info, static_cast<uint32_t>(value), sizeof(uint16_t));
            if (name) {
                const auto nameRange = FindRawRange(info, static_cast<uint32_t>(value));
                info.Imports.push_back({*dll, *name,
                    nameRange ? nameRange->Offset + sizeof(uint16_t) : 0,
                    dllRange ? dllRange->Offset : 0});
            }
        }
    }
}

inline void ReadPERelocations(const uint8_t* data, PEInfo& info,
                              const IMAGE_DATA_DIRECTORY& directory) {
    const auto range = FindRawRange(info, directory.VirtualAddress);
    if (directory.VirtualAddress == 0 || !range) return;
    size_t cursor = 0;
    while (cursor + sizeof(IMAGE_BASE_RELOCATION) <= range->Size) {
        IMAGE_BASE_RELOCATION block = {};
        if (!ReadFileField(data + range->Offset, range->Size, cursor, block) ||
            block.SizeOfBlock < sizeof(block) || block.SizeOfBlock > range->Size - cursor) break;
        const size_t entryCount =
            (block.SizeOfBlock - sizeof(block)) / sizeof(uint16_t);
        for (size_t index = 0; index < entryCount; ++index) {
            uint16_t entry = 0;
            if (!ReadFileField(data + range->Offset, range->Size,
                    cursor + sizeof(block) + index * sizeof(entry), entry)) break;
            const uint16_t type = entry >> 12;
            const uint32_t rva = block.VirtualAddress + (entry & 0x0fff);
            if (type == IMAGE_REL_BASED_DIR64) info.Relocations.push_back({rva, 8});
            else if (type == IMAGE_REL_BASED_HIGHLOW) info.Relocations.push_back({rva, 4});
        }
        cursor += block.SizeOfBlock;
    }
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
    if (optionalOffset > size || optionalSize > size - optionalOffset) return info;

    WORD magic = 0;
    if (!ReadFileField(data + optionalOffset, optionalSize, 0, magic)) return info;
    IMAGE_DATA_DIRECTORY exportDirectory = {}, importDirectory = {},
        relocationDirectory = {};
    if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        info.Is64Bit = true;
        if (!ReadOptionalHeader<IMAGE_OPTIONAL_HEADER64>(
            data + optionalOffset, optionalSize, info, exportDirectory,
            importDirectory, relocationDirectory)) return {};
    } else if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        if (!ReadOptionalHeader<IMAGE_OPTIONAL_HEADER32>(
            data + optionalOffset, optionalSize, info, exportDirectory,
            importDirectory, relocationDirectory)) return {};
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
    ReadPEImports(data, info, importDirectory);
    ReadPERelocations(data, info, relocationDirectory);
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
