# orbit_pe — PE Parser & Dependency Walker

A command-line utility for static analysis of Windows **Portable Executable (PE)** files. It parses and displays every major PE header, calculates section entropy, resolves all imported DLLs, and verifies that every imported function is actually exported by the target DLL.

```
   ____       __    _ __  ____             __
  / __ \_____/ /_  (_) / / __ \___  ____  / /___  __  __
 / / / / ___/ __ \/ / __/ / / / _ \/ __ \/ / __ \/ / / /
/ /_/ / /  / /_/ / / /_/ /_/ /  __/ /_/ / / /_/ / /_/ /
\____/_/  /_.___/_/\__/_____/\___/ .___/_/\____/\__, /
                                /_/            /____/
```

---

## Features

| Category | Details |
|---|---|
| **DOS Header** | Magic, PE offset, DOS stub detection and size |
| **File Header** | Machine type (x86/x64/ARM64), section count, timestamp, characteristic flags |
| **Optional Header** | Image base, entry point RVA, section/file alignment, subsystem, DLL characteristics (ASLR, DEP, CFG, …) |
| **Sections** | Name, virtual/raw size and offsets, flags, Shannon entropy with verdict |
| **Imports** | All imported DLLs and their functions (by name or ordinal) |
| **Exports** | Full export table including forwarded exports |
| **Dependency Walker** | Resolves each imported DLL on disk, checks architecture match, and verifies every imported function exists in the DLL's export table |

### Entropy verdicts

| Range | Verdict |
|---|---|
| < 1.0 | Empty/Null |
| 1.0 – 5.0 | Normal (code/data) |
| 5.0 – 6.5 | High (compressed?) |
| 6.5 – 7.5 | Very High (packed?) |
| ≥ 7.5 | Extreme (encrypted/compressed) |

### Dependency Walker output tags

| Tag | Meaning |
|---|---|
| `[OK]` | DLL found, all imported functions verified |
| `[WARN]` | DLL found, but one or more imported functions are missing from its exports |
| `[MISS]` | DLL not found anywhere on the system |
| `[ARCH!]` | DLL found but architecture does not match the analyzed PE |
| `[APISET]` | Virtual API Set contract (`api-ms-*` / `ext-ms-*`), not a real file |

---

## Requirements

- **Windows** (uses Win32 APIs: `CreateFileW`, `CreateFileMappingW`, `SearchPathW`, etc.)
- **Visual Studio 2022** (C++17 or later)
- Targets: **x64** and **ARM64**

---

## Build

1. Open `pe_analyzer.slnx` in Visual Studio 2022.
2. Select the desired configuration (`Debug` or `Release`) and platform (`x64` or `ARM64`).
3. Build → the output binary is `orbit_pe.exe`.

---

## Usage

```
orbit_pe.exe <file_path>
```

**Examples:**

```cmd
orbit_pe.exe C:\Windows\System32\notepad.exe
orbit_pe.exe C:\Windows\System32\kernel32.dll
orbit_pe.exe .\myapp.exe
```

### Sample output (truncated)

```
========================================
 DOS HEADER
========================================
Magic:         0x5A4D
PE Offset:     0xE8 (232)
DOS Stub:      Yes (216 bytes)

========================================
 FILE HEADER
========================================
Machine:       0x8664 (x64)
Sections:      6
Timestamp:     0x5E5E5E5E (...)
Flags:         0x0022
               - EXECUTABLE_IMAGE
               - LARGE_ADDRESS_AWARE

========================================
 SECTIONS
========================================
Name       VirtSize   VirtAddr   RawSize    RawOff     Entropy  Flags
---------- ---------- ---------- ---------- ---------- -------- -----
.text      0x0001A3B0 0x00001000 0x0001A400 0x00000400 6.12     CODE|EXECUTE|READ
           Verdict: High (compressed?)
.rdata     0x00008F20 0x0001C000 0x00009000 0x0001A800 4.87     INITIALIZED_DATA|READ
           Verdict: Normal (code/data)

========================================
 DEPENDENCY WALKER
========================================
Total DLLs: 3 | Found: 2 | API Sets: 1 | Missing: 0

[OK]     KERNEL32.dll -> C:\Windows\System32\KERNEL32.DLL
[OK]     USER32.dll -> C:\Windows\System32\USER32.dll
[APISET] api-ms-win-core-file-l1-1-0.dll
```

---

## Project structure

```
pe_analyzer/
├── pe_analyzer.cpp     # Entry point: parses args, drives output
├── pe_file.h/.cpp      # Memory-mapped PE file I/O and RVA resolution
├── pe_parser.h/.cpp    # Parses DOS/File/Optional headers, sections, imports, exports
├── pe_depwalker.h/.cpp # Resolves DLL dependencies and verifies imported functions
├── pe_types.h          # Shared data structures (DosHeaderInfo, SectionInfo, etc.)
├── pe_report.h/.cpp    # (placeholder for future report generation)
└── pch.h               # Precompiled header (Windows SDK includes)
```

---

## License

MIT License. See [LICENSE](LICENSE) for details.
