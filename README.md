# orbit_pe — PE Parser & Dependency Walker

![C++17](https://img.shields.io/badge/C++-17-blue.svg?logo=c%2B%2B)
![Platform](https://img.shields.io/badge/Platform-Windows_x64_%7C_ARM64-lightgrey.svg?logo=windows)
![License](https://img.shields.io/badge/License-MIT-green.svg)

A command-line utility for static analysis of Windows **Portable Executable (PE)** files. It parses and displays every major PE header, calculates section entropy, resolves all imported DLLs, and verifies that every imported function is actually exported by the target DLL.

       ____       __    _ __  ____             __
      / __ \_____/ /_  (_) / / __ \___  ____  / /___  __  __
     / / / / ___/ __ \/ / __/ / / / _ \/ __ \/ / __ \/ / / /
    / /_/ / /  / /_/ / / /_/ /_/ /  __/ /_/ / / /_/ / /_/ /
    \____/_/  /_.___/_/\__/_____/\___/ .___/_/\____/\__, /
                                    /_/            /____/
                          www.orbitdeploy.com

---

## 🔥 Features

| Category | Details |
| :--- | :--- |
| **DOS Header** | Magic, PE offset, custom DOS stub detection and size |
| **File Header** | Machine type (x86/x64/ARM64), section count, timestamp, characteristic flags |
| **Optional Header** | Image base, entry point RVA, section/file alignment, subsystem, DLL characteristics (ASLR, DEP, CFG, …) |
| **Sections** | Name, virtual/raw size and offsets, flags, Shannon entropy with verdict |
| **Imports** | All imported DLLs and their functions (by name or ordinal) |
| **Exports** | Full export table including forwarded exports |
| **Dependency Walker** | Resolves each imported DLL on disk, checks architecture match, and verifies every imported function exists in the DLL's export table |

### Entropy Verdicts

| Range | Verdict |
| :--- | :--- |
| `< 1.0` | Empty/Null |
| `1.0 – 5.0` | Normal (code/data) |
| `5.0 – 6.5` | High (compressed?) |
| `6.5 – 7.5` | Very High (packed?) |
| `≥ 7.5` | Extreme (encrypted/compressed) |

### Dependency Walker Output Tags

| Tag | Meaning |
| :--- | :--- |
| `[OK]` | DLL found, all imported functions verified |
| `[WARN]` | DLL found, but one or more imported functions are missing from its exports |
| `[MISS]` | DLL not found anywhere on the system |
| `[ARCH!]` | DLL found but architecture does not match the analyzed PE |
| `[APISET]` | Virtual API Set contract (`api-ms-*` / `ext-ms-*`), not a real file |

---

## ⚙️ Requirements

* **Windows** (uses Win32 APIs: CreateFileW, CreateFileMappingW, SearchPathW, etc.)
* **Visual Studio 2022** (C++17 or later)
* Targets: **x64** and **ARM64**

---

## 🛠️ Build

1. Open `pe_analyzer.slnx` in Visual Studio 2022.
2. Select the desired configuration (`Debug` or `Release`) and platform (`x64` or `ARM64`).
3. Build → the output binary is `orbit_pe.exe`.

---

## 🚀 Usage

    orbit_pe.exe <file_path>

**Examples:**

    orbit_pe.exe C:\Windows\System32\notepad.exe
    orbit_pe.exe C:\Windows\System32\kernel32.dll
    orbit_pe.exe .\myapp.exe

*(Sample output truncated for brevity. See full examples in action within the tool).*

---

## 📂 Project Structure

    pe_analyzer/
    ├── pe_analyzer.cpp     # Entry point: parses args, drives output
    ├── pe_file.h/.cpp      # Memory-mapped PE file I/O and RVA resolution
    ├── pe_parser.h/.cpp    # Parses DOS/File/Optional headers, sections, imports, exports
    ├── pe_depwalker.h/.cpp # Resolves DLL dependencies and verifies imported functions
    ├── pe_types.h          # Shared data structures
    ├── pe_report.h/.cpp    # (placeholder for future report generation)
    └── pch.h               # Precompiled header (Windows SDK includes)

---

## 🤝 Support & More Tools

This tool is part of the **OrbitDeploy** research initiative, focused on building lightweight, zero-overhead C++ utilities for system administrators and reverse engineers. 

If you find this utility helpful for your static analysis workflows, please consider **giving this repository a ⭐ star** to stay updated on future releases and undocumented Windows API research!

Visit [OrbitDeploy.com](https://www.orbitdeploy.com) for more tools.

---

## 📄 License

MIT License. See [LICENSE](LICENSE) for details.
