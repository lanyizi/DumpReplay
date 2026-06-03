// main.cpp — Surrogate-based dump replayer
// Usage: DumpReplay --execute-surrogate <dump.dmp> [--call <func_va> <this> <arg0>]

#include <Windows.h>
#include <dbghelp.h>
#include <tlhelp32.h>
#include <wil/resource.h>

#include "snapshot.h"
#include "surrogate.h"
#include "trace.h"

#include <cstdint>
#include <fstream>
#include <iostream>
#include <nlohmann/json.hpp>
#include <sstream>
#include <string>
#include <type_traits>
#include <vector>

namespace
{
    using dumpreplay::SnapshotSummary;

    // ---- Minidump file reader ----
    class FileReader
    {
    public:
        explicit FileReader(const wchar_t* path) { stream_.open(path, std::ios::binary); }
        bool is_open() const { return stream_.is_open(); }

        template <typename T>
        bool read(std::uint64_t offset, T& value)
        {
            static_assert(std::is_trivially_copyable<T>::value, "");
            stream_.clear();
            stream_.seekg(static_cast<std::streamoff>(offset), std::ios::beg);
            if (!stream_) return false;
            stream_.read(reinterpret_cast<char*>(&value), sizeof(T));
            return static_cast<bool>(stream_);
        }

        bool read_bytes(std::uint64_t offset, void* data, std::size_t size)
        {
            stream_.clear();
            stream_.seekg(static_cast<std::streamoff>(offset), std::ios::beg);
            if (!stream_) return false;
            stream_.read(reinterpret_cast<char*>(data), static_cast<std::streamsize>(size));
            return static_cast<bool>(stream_);
        }

    private:
        std::ifstream stream_;
    };

    // ---- UTF helpers ----
    std::string to_utf8(const std::wstring& text)
    {
        if (text.empty()) return {};
        int n = WideCharToMultiByte(CP_UTF8, 0, text.c_str(), static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
        if (n <= 0) return {};
        std::string result(static_cast<std::size_t>(n), '\0');
        WideCharToMultiByte(CP_UTF8, 0, text.c_str(), static_cast<int>(text.size()), &result[0], n, nullptr, nullptr);
        return result;
    }

    std::wstring to_wide_from_utf8(const std::string& text)
    {
        if (text.empty()) return {};
        int n = MultiByteToWideChar(CP_UTF8, 0, text.c_str(), static_cast<int>(text.size()), nullptr, 0);
        if (n <= 0) return {};
        std::wstring result(static_cast<std::size_t>(n), L'\0');
        MultiByteToWideChar(CP_UTF8, 0, text.c_str(), static_cast<int>(text.size()), &result[0], n);
        return result;
    }

    std::string hex_u64(std::uint64_t v)
    {
        std::ostringstream oss;
        oss << "0x" << std::hex << std::uppercase << v;
        return oss.str();
    }

    std::string read_minidump_string(FileReader& reader, std::uint32_t rva)
    {
        std::uint32_t len = 0;
        if (!reader.read(rva, len) || len == 0 || len > 64 * 1024) return {};
        std::wstring wide(len / sizeof(wchar_t), L'\0');
        if (!reader.read_bytes(static_cast<std::uint64_t>(rva) + sizeof(len), &wide[0], len))
            return {};
        if (!wide.empty() && wide.back() == L'\0') wide.pop_back();
        return to_utf8(wide);
    }

    // ---- Parse minidump: extract modules + memory64 ranges ----
    bool parse_dump_for_execution(const wchar_t* path, SnapshotSummary& summary)
    {
        FileReader reader(path);
        if (!reader.is_open())
        {
            std::cerr << "Failed to open dump file" << std::endl;
            return false;
        }

        MINIDUMP_HEADER header{};
        if (!reader.read(0, header) || header.Signature != MINIDUMP_SIGNATURE)
        {
            std::cerr << "Not a valid minidump file" << std::endl;
            return false;
        }

        summary.dump_path = to_utf8(path);

        std::vector<MINIDUMP_DIRECTORY> dirs(header.NumberOfStreams);
        if (!reader.read_bytes(header.StreamDirectoryRva, dirs.data(),
                               dirs.size() * sizeof(MINIDUMP_DIRECTORY)))
        {
            std::cerr << "Failed to read stream directory" << std::endl;
            return false;
        }

        for (const auto& d : dirs)
        {
            if (d.StreamType == ModuleListStream)
            {
                std::uint32_t count = 0;
                if (!reader.read(d.Location.Rva, count)) continue;
                std::uint64_t cursor = d.Location.Rva + sizeof(count);
                for (std::uint32_t i = 0; i < count; ++i)
                {
                    MINIDUMP_MODULE m{};
                    if (!reader.read(cursor, m)) break;
                    summary.modules.push_back({
                        read_minidump_string(reader, m.ModuleNameRva),
                        m.BaseOfImage, m.SizeOfImage, m.CheckSum, m.TimeDateStamp
                    });
                    cursor += sizeof(MINIDUMP_MODULE);
                }
            }
            else if (d.StreamType == Memory64ListStream)
            {
                std::uint64_t count = 0, baseRva = 0;
                if (!reader.read(d.Location.Rva, count) ||
                    !reader.read(d.Location.Rva + sizeof(count), baseRva))
                    continue;
                std::uint64_t cursor = d.Location.Rva + sizeof(count) + sizeof(baseRva);
                std::uint64_t dataOff = 0;
                for (std::uint64_t i = 0; i < count; ++i)
                {
                    MINIDUMP_MEMORY_DESCRIPTOR64 r{};
                    if (!reader.read(cursor, r)) break;
                    summary.memory64_ranges.push_back({r.StartOfMemoryRange, r.DataSize, baseRva + dataOff});
                    dataOff += r.DataSize;
                    cursor += sizeof(MINIDUMP_MEMORY_DESCRIPTOR64);
                }
            }
            else if (d.StreamType == ThreadListStream)
            {
                std::uint32_t count = 0;
                if (!reader.read(d.Location.Rva, count)) continue;
                std::uint64_t cursor = d.Location.Rva + sizeof(count);
                for (std::uint32_t i = 0; i < count; ++i)
                {
                    MINIDUMP_THREAD t{};
                    if (!reader.read(cursor, t)) break;
                    summary.threads.push_back({
                        t.ThreadId,
                        t.Teb,
                        t.Stack.StartOfMemoryRange,
                        t.Stack.StartOfMemoryRange + t.Stack.Memory.DataSize
                    });
                    cursor += sizeof(MINIDUMP_THREAD);
                }
            }
        }

        if (summary.modules.empty() && summary.memory64_ranges.empty())
        {
            std::cerr << "No modules or memory found in dump" << std::endl;
            return false;
        }
        return true;
    }

    void print_usage()
    {
        std::wcout << L"Usage:\n";
        std::wcout << L"  DumpReplay --execute-surrogate <dump.dmp> [--call <func> <this> <arg0>] [--call2 <func> <this>] [--debug] [--pause]\n";
    }
}

int wmain(int argc, wchar_t* argv[])
{
    // Set console code page to UTF-8 so console known how to interpret string data
    SetConsoleOutputCP(CP_UTF8);

    // Enable buffering to prevent VS from chopping up UTF-8 byte sequences
    setvbuf(stdout, nullptr, _IOFBF, 1000);

    // Kill any leftover surrogate from previous runs
    {
        HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (hSnap != INVALID_HANDLE_VALUE)
        {
            PROCESSENTRY32W pe = { sizeof(pe) };
            if (Process32FirstW(hSnap, &pe))
            {
                do {
                    if (_wcsicmp(pe.szExeFile, L"Surrogate.exe") == 0)
                    {
                        HANDLE h = OpenProcess(PROCESS_TERMINATE, FALSE, pe.th32ProcessID);
                        if (h) { TerminateProcess(h, 0); CloseHandle(h); }
                    }
                } while (Process32NextW(hSnap, &pe));
            }
            CloseHandle(hSnap);
        }
    }

    if (argc < 2 || std::wcscmp(argv[1], L"--execute-surrogate") != 0)
    {
        print_usage();
        return 1;
    }

    // Parse args
    std::wstring dumpPath;
    bool do_call = false, do_call2 = false, debug_mode = false, pause_mode = false;
    std::uint64_t call_func_va = 0, call_this = 0, call_arg0 = 0;
    std::uint64_t call2_func_va = 0, call2_this = 0;

    for (int i = 2; i < argc; ++i)
    {
        if (std::wcscmp(argv[i], L"--call") == 0 && i + 3 < argc)
        {
            do_call = true;
            try { call_func_va = std::stoull(to_utf8(argv[i+1]), nullptr, 16); } catch(...) {}
            try { call_this    = std::stoull(to_utf8(argv[i+2]), nullptr, 16); } catch(...) {}
            try { call_arg0    = std::stoull(to_utf8(argv[i+3]), nullptr, 16); } catch(...) {}
            i += 3;
            continue;
        }
        if (std::wcscmp(argv[i], L"--call2") == 0 && i + 2 < argc)
        {
            do_call2 = true;
            try { call2_func_va = std::stoull(to_utf8(argv[i+1]), nullptr, 16); } catch(...) {}
            try { call2_this    = std::stoull(to_utf8(argv[i+2]), nullptr, 16); } catch(...) {}
            i += 2;
            continue;
        }
        if (std::wcscmp(argv[i], L"--debug") == 0)
        {
            debug_mode = true;
            continue;
        }
        if (std::wcscmp(argv[i], L"--pause") == 0)
        {
            pause_mode = true;
            continue;
        }
        if (dumpPath.empty()) dumpPath = argv[i];
    }

    if (dumpPath.empty()) { std::wcerr << L"missing dump file path\n"; return 1; }

    // Parse dump directly (no snapshot JSON needed)
    SnapshotSummary summary;
    if (!parse_dump_for_execution(dumpPath.c_str(), summary))
    {
        std::cerr << "Failed to parse dump file" << std::endl;
        return 1;
    }

    trace("Parsed: {} modules, {} memory ranges", summary.modules.size(), summary.memory64_ranges.size());

    // Find binary directory
    wchar_t selfPath[MAX_PATH] = {};
    GetModuleFileNameW(nullptr, selfPath, MAX_PATH);
    std::wstring dir(selfPath);
    dir = dir.substr(0, dir.rfind(L'\\') + 1);
    std::wstring surrPath = dir + L"Surrogate.exe";

    // Create done event
    wchar_t doneEventName[64];
    swprintf_s(doneEventName, L"StubDllDone_%u", GetCurrentProcessId());
    wil::unique_event hDoneEvent{ CreateEventW(nullptr, TRUE, FALSE, doneEventName) };
    if (!hDoneEvent) { std::cout << R"({"error":"CreateEvent failed"})" << std::endl; return 1; }

    // Build payload
    struct CallPayload { std::uint32_t func_va; std::uint32_t this_ptr; std::uint32_t arg0; std::uint32_t func2_va; std::uint32_t this2_ptr; std::uint32_t debug; wchar_t event_name[64]; wchar_t done_event_name[64]; };
    CallPayload payload = {};
    if (do_call)   { payload.func_va  = static_cast<std::uint32_t>(call_func_va);  payload.this_ptr  = static_cast<std::uint32_t>(call_this);  payload.arg0  = static_cast<std::uint32_t>(call_arg0); }
    if (do_call2)  { payload.func2_va = static_cast<std::uint32_t>(call2_func_va); payload.this2_ptr = static_cast<std::uint32_t>(call2_this); }
    if (debug_mode) { payload.debug    = 1; }
    payload.event_name[0] = 0;
    wcscpy_s(payload.done_event_name, doneEventName);

    // ---- helpers ----
    struct PipeResult { std::uint32_t error_code; std::uint32_t last_error; char message[256]; };

    auto check_alive = [](HANDLE hProc, dumpreplay::SurrogateResult& res) -> bool
    {
        DWORD code = STILL_ACTIVE;
        if (!GetExitCodeProcess(hProc, &code)) return true; // assume alive
        if (code == STILL_ACTIVE) return true;
        res.log.push_back("surrogate exited with code 0x" + hex_u64(code));
        res.error = "surrogate exited: " + std::to_string(code);
        return false;
    };

    // Create named pipe (overlapped for ConnectNamedPipe only; read/write remain sync)
    const wchar_t* pipeName = L"\\\\.\\pipe\\DumpReplayPipe";
    wil::unique_handle hPipe{
        CreateNamedPipeW(pipeName,
                         PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                         PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                         1,
                         sizeof(CallPayload) + 256,
                         sizeof(PipeResult) + 256,
                         0, nullptr)
    };
    if (!hPipe) { std::cout << R"({"error":"CreateNamedPipe failed"})" << std::endl; return 1; }
    wil::unique_event hSurrogateRunEvent{ CreateEventW(nullptr, FALSE, FALSE, L"DumpReplaySurrogateRun1") };
    if (!hSurrogateRunEvent) { std::cout << R"({"error":"CreateEvent failed"})" << std::endl; return 1; }

    // Step 1: Launch surrogate (no cmd line needed — pipe name is hardcoded)
    auto res = dumpreplay::launch_surrogate(summary, surrPath.c_str());
    if (!res.launched)
    {
        std::cout << R"({"error":")" << res.error << "\"}" << std::endl;
        return 1;
    }

    // --pause: let user attach debugger before mapping
    if (pause_mode)
    {
        std::cout << "\n[PAUSE] Surrogate PID=" << res.dwProcessId
                    << " — attach debugger now, then press Enter..." << std::endl;
        std::cin.get();
    }
    
    // Step 2: Map dump memory
    std::wstring dump_w = dumpPath;
    if (!dumpreplay::map_dump_into_surrogate(res, summary, dump_w.c_str()))
    {
        res.log.push_back("mapping failed: " + res.error);
        nlohmann::json out; out["error"] = res.error; out["log"] = res.log;
        std::cout << out.dump(2) << std::endl;
        TerminateProcess(res.hProcess.get(), 1);
        return 1;
    }

    trace("resuming surrogate (start surrogate mainCRTStartup)...");
    ResumeThread(res.hThread.get());

    // Step 3: Overlapped ConnectNamedPipe BEFORE resuming, then resume
    wil::unique_event hPipeReady{ CreateEventW(nullptr, TRUE, FALSE, nullptr) };
    OVERLAPPED olPipe = {};
    olPipe.hEvent = hPipeReady.get();
    ConnectNamedPipe(hPipe.get(), &olPipe); // non-blocking; may already be ERROR_PIPE_CONNECTED
    DWORD pipeErr = GetLastError();
    bool pipeConnected = (pipeErr == ERROR_PIPE_CONNECTED);
    if (!pipeConnected && pipeErr != ERROR_IO_PENDING)
    {
        res.log.push_back("ConnectNamedPipe unexpected error: " + std::to_string(pipeErr));
        nlohmann::json out; out["error"] = "ConnectNamedPipe failed"; out["log"] = res.log;
        std::cout << out.dump(2) << std::endl;
        TerminateProcess(res.hProcess.get(), 1);
        return 1;
    }

    trace("resuming surrogate #2 (let surrogate mainCRTStartup proceed to 1st ReadFile)...");
    hSurrogateRunEvent.SetEvent();

    if (pause_mode)
    {
        std::cout << "\n[PAUSE] pause again for debugging (surrogate should be at first ReadFile now) — attach debugger if not already, then press Enter..." << std::endl;
        std::cin.get();
    }

    // Step 4: Wait for pipe (or surrogate crash)
    if (!pipeConnected)
    {
        HANDLE waits[2] = { hPipeReady.get(), res.hProcess.get() };
        DWORD wr = WaitForMultipleObjects(2, waits, FALSE, 30000);
        if (wr == WAIT_OBJECT_0 + 1) { if (!check_alive(res.hProcess.get(), res)) { nlohmann::json out; out["error"] = res.error; out["log"] = res.log; std::cout << out.dump(2) << std::endl; return 1; } }
        else if (wr != WAIT_OBJECT_0) { res.log.push_back("pipe connect timeout/error: " + std::to_string(wr)); nlohmann::json out; out["error"] = "pipe connect timeout"; out["log"] = res.log; std::cout << out.dump(2) << std::endl; TerminateProcess(res.hProcess.get(), 1); return 1; }
    }

    if (!check_alive(res.hProcess.get(), res)) { nlohmann::json out; out["error"] = res.error; out["log"] = res.log; std::cout << out.dump(2) << std::endl; return 1; }

    // Step 5: Write payload (sync, simple)
    {
        DWORD w = 0;
        if (!WriteFile(hPipe.get(), &payload, sizeof(payload), &w, nullptr) || w != sizeof(payload))
        {
            res.log.push_back("WriteFile payload failed: " + std::to_string(GetLastError()));
            if (!check_alive(res.hProcess.get(), res))
            { nlohmann::json out; out["error"] = res.error; out["log"] = res.log; std::cout << out.dump(2) << std::endl; return 1; }
            TerminateProcess(res.hProcess.get(), 1);
            nlohmann::json out; out["error"] = "WriteFile payload failed"; out["log"] = res.log;
            std::cout << out.dump(2) << std::endl;
            return 1;
        }
    }

    // Step 6: Wait for StubDll (also watch for surrogate crash)
    DWORD doneTimeout = debug_mode ? INFINITE : 60000;
    trace("waiting for StubDll (timeout={})...", debug_mode ? "INFINITE" : "60s");
    {
        HANDLE waits2[2] = { hDoneEvent.get(), res.hProcess.get() };
        DWORD wr = WaitForMultipleObjects(2, waits2, FALSE, doneTimeout);
        if (wr == WAIT_OBJECT_0 + 1) { if (!check_alive(res.hProcess.get(), res)) { nlohmann::json out; out["error"] = res.error; out["log"] = res.log; std::cout << out.dump(2) << std::endl; return 1; } }
        else if (wr != WAIT_OBJECT_0) { res.log.push_back("DoneEvent timeout/crash"); trace("StubDll wait result=%u", wr); }
        else { trace("StubDll done"); }
    }

    // Step 7: Read result from pipe (sync, simple)
    PipeResult pipeResult;
    pipeResult.error_code = 99; pipeResult.last_error = 0; pipeResult.message[0] = 0;
    DWORD r = 0;
    if (ReadFile(hPipe.get(), &pipeResult, sizeof(pipeResult), &r, nullptr) && r >= sizeof(pipeResult))
    {
        trace("pipe result: code=%u lastErr=%u msg=%s",
              pipeResult.error_code, pipeResult.last_error, pipeResult.message);
        res.log.push_back("surrogate: code=" + std::to_string(pipeResult.error_code)
                          + " msg=" + pipeResult.message);
    }
    else
    {
        res.log.push_back("no pipe result (worker may have crashed)");
    }

    // Kill surrogate (skip if debugging or crash-test: let debugger control lifetime)
    if (!do_call2 && !debug_mode)
        TerminateProcess(res.hProcess.get(), 0);
    else
        trace("keeping surrogate alive (debug/crash-test mode)");

    nlohmann::json out;
    out["launched"] = res.launched;
    out["mapped"]   = res.mapped;
    out["bytes_mapped"] = res.bytes_mapped;
    out["log"] = res.log;
    if (!res.error.empty()) out["error"] = res.error;
    std::cout << out.dump(2) << std::endl;
    return 0;
}