#include "pe_file.h"

void pe_file::Close()
{
	if (pBuf) { UnmapViewOfFile(pBuf); pBuf = nullptr; }
	if (fMapHandle) { CloseHandle(fMapHandle); fMapHandle = NULL; }
	if (fHandle != INVALID_HANDLE_VALUE) { CloseHandle(fHandle); fHandle = INVALID_HANDLE_VALUE; }
	fileSize = 0;
}

pe_file::~pe_file()
{
	Close();
}

bool pe_file::Open(const std::wstring& path)
{
	fHandle = CreateFileW(
		path.c_str(),
		GENERIC_READ,
		FILE_SHARE_READ | FILE_SHARE_WRITE,
		NULL,
		OPEN_EXISTING,
		FILE_ATTRIBUTE_NORMAL,
		NULL
	);
	if (fHandle == INVALID_HANDLE_VALUE) {
		return false;
	}

	LARGE_INTEGER FileSizeHigh;
	if (!GetFileSizeEx(fHandle, &FileSizeHigh)) {
		Close();
		return false;
	}
	fileSize = static_cast<size_t>(FileSizeHigh.QuadPart);

	fMapHandle = CreateFileMappingW(fHandle, NULL, PAGE_READONLY, 0, 0, NULL);
	if (fMapHandle == NULL) {
		Close();
		return false;
	}

	pBuf = static_cast<const uint8_t*>(MapViewOfFile(fMapHandle, FILE_MAP_READ, 0, 0, 0));
	if (pBuf == nullptr) {
		Close();
		return false;
	}

	// 1. Validate DOS header (magic must be 'MZ' / 0x5A4D)
	auto dos = At<IMAGE_DOS_HEADER>(0);
	if (!dos || dos->e_magic != IMAGE_DOS_SIGNATURE) {
		Close();
		return false;
	}

	// e_lfanew is a signed LONG; reject negative or zero values
	if (dos->e_lfanew <= 0) {
		Close();
		return false;
	}

	// 2. Validate PE signature (must be 'PE\0\0' / 0x00004550)
	auto sig = At<uint32_t>(dos->e_lfanew);
	if (!sig || *sig != IMAGE_NT_SIGNATURE) {
		Close();
		return false;
	}

	lfanew = dos->e_lfanew;

	// 3. Read IMAGE_FILE_HEADER (immediately follows the 4-byte PE signature)
	auto fileHdr = At<IMAGE_FILE_HEADER>(dos->e_lfanew + 4);
	NumberOfSections = fileHdr->NumberOfSections;
	SizeOfOptionalHeader = fileHdr->SizeOfOptionalHeader;

	// 4. Determine bitness from the Optional Header magic
	//    0x10B = PE32 (32-bit), 0x20B = PE32+ (64-bit)
	auto magic = At<uint16_t>(dos->e_lfanew + 4 + sizeof(IMAGE_FILE_HEADER));
	if (!magic) {
		Close();
		return false;
	}

	if (*magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC)
		m_is64 = true;
	else if (*magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC)
		m_is64 = false;
	else {
		Close();
		return false;
	}

	return true;
}

const uint8_t* pe_file::RawBytes(size_t offset, size_t len) const
{
	if (offset + len > fileSize) return nullptr;
	return pBuf + offset;
}

uint32_t pe_file::RvaToFileOffset(uint32_t rva) const
{
	auto sectionTableOffset = lfanew + 4 + sizeof(IMAGE_FILE_HEADER) + SizeOfOptionalHeader;
	for (int i = 0; i < NumberOfSections; i++) {
		size_t secOffset = sectionTableOffset + (i * sizeof(IMAGE_SECTION_HEADER));
		auto sec = At<IMAGE_SECTION_HEADER>(secOffset);
		if (!sec) break;
		if (rva >= sec->VirtualAddress && rva < sec->VirtualAddress + sec->Misc.VirtualSize) {
			return sec->PointerToRawData + (rva - sec->VirtualAddress);
		}
	}
	return 0;
}

const char* pe_file::RvaToPtr(uint32_t rva) const {
	uint32_t offset = RvaToFileOffset(rva);
	if (offset == 0 || offset >= fileSize) return nullptr;
	return reinterpret_cast<const char*>(pBuf + offset);
}
