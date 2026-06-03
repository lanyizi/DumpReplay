# DumpReplay — Native Minidump Replay Tool

*This project was developed primarily by **GitHub Copilot** (with DeepSeek V4 Pro)
under human direction*

---

A Windows x86 tool that maps a minidump's memory into a live surrogate process and executes
arbitrary functions from the captured process image — enabling analysis, crash
reproduction, and dynamic inspection of dump-file code.

Initially built to study and execute functions from Red Alert 3 crash dumps.

## How It Works

```mermaid
flowchart LR
    subgraph Host["DumpReplay.exe (host)"]
        A1["1. Parse minidump"]
        A2["2. Launch surrogate<br/>(suspended)"]
        A3["3. Map dump memory<br/>+ WriteProcessMemory"]
    end

    subgraph Surrogate["Surrogate.exe (CRT-free)"]
        B1["4. Named pipe handshake"]
        B2["5. LoadLibrary(StubDll)"]
        B3["6. Call entry point"]
    end

    subgraph StubDll["StubDll.dll"]
        C1["IAT patching"]
        C2["Hook installation"]
        C3["Function execution"]
        C4["Result validation"]
    end

    A3 -->|"WriteProcessMemory"| Surrogate
    Host -->|"named pipe<br/>(payload / result)"| Surrogate
    B2 --> StubDll
    B3 --> StubDll
    C1 --> C2 --> C3 --> C4
```

1. **Parse** the minidump to extract modules, memory ranges, and thread information.
2. **Launch** a minimal surrogate process (CRT-free, fixed base address) suspended.
3. **Map** the dump's main module and memory ranges into the surrogate at their
   original addresses via `WriteProcessMemory`, so that dump functions can execute
   in their native memory context — global variables, vtables, and cross-references
   all resolve correctly.
4. **Resume** the surrogate; it connects via a named pipe, loads `StubDll.dll`,
   and calls its entry point.
5. **StubDll** patches the target module's IAT (all imports → fail-fast trampolines),
   installs JMP hooks over selected functions, then executes the requested dump
   functions in a worker thread. Mock implementations can be installed for specific
   imports (e.g. memory allocators, synchronization primitives) to support more
   complex dump code.
6. **Results** (function output validation, pipe result) are returned to the host as JSON.

## Build Requirements

- **Windows** (x86-only — 32-bit dump replay requires a 32-bit process)
- **MSVC** with C++20
- **CMake** >= 3.21
- **vcpkg** packages: `nlohmann-json`, `WIL`

```powershell
cmake --preset msvc-x86-release
cmake --build out/build/msvc-x86-release
```

## Usage

```powershell
DumpReplay --execute-surrogate <dump.dmp> [--call <func_va> <this> <arg0>] [--call2 <func_va> <this>] [--debug]
```

| Flag | Description |
|------|-------------|
| `--call <va> <this> <arg0>` | Execute a dump function in a worker thread, then validate the EASTL vector result (see below) |
| `--call2 <va> <this>` | Execute a second dump function in the main thread — intended for crash reproduction, no validation |
| `--debug` | StubDll spins until a debugger attaches, then hits an `int 3` breakpoint before running tests |

To call other dump functions, modify the `CallPayload` struct in `main.cpp`
and the validation logic in `stub_dll.cpp`.

### Built-in Function Addresses (RA3 1.12 retail version)

These are the functions currently wired into the tool for the Red Alert 3 1.12 (retail version) dump:

| Address | Purpose | Usage |
|---------|---------|-------|
| `0x71A380` | EASTL vector manipulation | `--call 71A380 <this_ptr> <count>` — tests allocation of `count` elements; validates begin/end/capacity invariants |
| `0x71C650` | Crash reproduction site | `--call2 71C650 <this_ptr>` — calls a function known to crash at `0x71C7C7`; used to verify the replay faithfully reproduces the original fault |

Two allocation hooks are installed to mock RA3's custom allocators:

| Hook Address | Mock |
|-------------|------|
| `0x4169E0` | `MockAllocateMemory` (6-param allocator) |
| `0x416720` | `MockAllocateMemory2` (1-param `malloc`-style) |

### Example

```powershell
DumpReplay --execute-surrogate game_crash.dmp --call 71A380 0 10
```

Output is JSON to stdout:

```json
{
  "bytes_mapped": 2954457088,
  "launched": true,
  "mapped": true,
  "log": [
    "surrogate launched (PID=50500)",
    "pre-alloc: 64929 blocks ok, 607 failed",
    "ourMappings: 64929 blocks, 46412 used, 18516 freed",
    "mapped 2817 MB / total dump 2829 MB"
  ]
}
```

## Project Structure

```
src/
├── main.cpp              Host CLI — dump parsing, surrogate lifecycle, pipe I/O
├── snapshot.h            Shared data structures (SnapshotSummary, ModuleSummary, ...)
├── snapshot.cpp          Struct definitions (parsing is inline in main.cpp)
├── surrogate.h           SurrogateResult struct and function declarations
├── surrogate.cpp         Core memory mapping — pre-allocation, WPM, VirtualFree
├── surrogate_main.cpp    CRT-free surrogate entry — named pipe, LoadLibrary, worker thread
├── stub_dll.cpp          StubDll — IAT patching, JMP hooks, function execution and validation
├── filler.asm            32 MB INT3 filler (linked into Surrogate.exe only)
└── trace.h               Timing trace utility (std::format + std::chrono)
```
