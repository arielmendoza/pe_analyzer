#pragma once
#include "pch.h"

class pe_file {
private:
    HANDLE fHandle = INVALID_HANDLE_VALUE;
    HANDLE fMapHandle = NULL;
    const uint8_t* pBuf = nullptr;
    size_t fileSize = 0;
    bool m_is64 = false;
    void Close();
    int32_t  lfanew=0;
    uint16_t  NumberOfSections=0;
    int32_t SizeOfOptionalHeader = 0;
public:
    pe_file() = default;
    ~pe_file();

    pe_file(const pe_file&) = delete;
    pe_file& operator=(const pe_file&) = delete;

    bool Open(const std::wstring& path);
    size_t Size() const { return fileSize; }
    bool Is64Bit() const { return m_is64; }

    template<typename T>
    const T* At(size_t offset) const {
        if (offset + sizeof(T) > fileSize) return nullptr;
        return reinterpret_cast<const T*>(pBuf + offset);
    }

    const uint8_t* RawBytes(size_t offset, size_t len) const;
    uint32_t RvaToFileOffset(uint32_t rva) const;
    const char* RvaToPtr(uint32_t rva) const;
};