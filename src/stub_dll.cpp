// stub_dll.cpp — Injected DLL: IAT patching, hook installation, function execution.
// Entry point: NativeInjectionEntryPoint (called by surrogate via LoadLibrary + GetProcAddress).
// Receives call parameters via named pipe payload forwarded by surrogate_main.cpp.

#include <Windows.h>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

// ---- Timing trace (DLL-safe: GetTickCount64 + printf) ----
static DWORD s_dllStartMs = 0;
static void dll_trace(const char* fmt, ...)
{
    if (!s_dllStartMs) s_dllStartMs = GetTickCount64();
    auto elapsed = GetTickCount64() - s_dllStartMs;
    printf("[%6llums] ", elapsed);
    va_list args;
    va_start(args, fmt);
    vprintf(fmt, args);
    va_end(args);
    printf("\n");
}

// =========================================================================
// Entry point info (passed by surrogate as RemoteEntryInfo)
// =========================================================================
struct RemoteEntryInfo
{
    std::uint32_t host_pid;
    const char*   user_data;
    std::uint32_t user_data_size;
};

// Payload format (passed as user_data during injection)
#pragma pack(push, 1)
struct CallPayload
{
    // Test 1: EASTL vector (validate result)
    std::uint32_t func_va;
    std::uint32_t this_ptr;
    std::uint32_t arg0;
    // Test 2: crash repro (no validation, expect crash at 0x71C7C7)
    std::uint32_t func2_va;
    std::uint32_t this2_ptr;
    std::uint32_t debug;          // non-zero: wait for debugger before tests
    wchar_t       event_name[64];
    wchar_t       done_event_name[64];
};
#pragma pack(pop)

// =========================================================================
// IAT fail-fast state
// =========================================================================
struct ImportInfo { const char* dll; const char* func; std::uint32_t ord; void* slot; };
static ImportInfo     s_imports[4096];
static std::uint32_t  s_importCount = 0;

extern "C" __declspec(dllexport) void __cdecl StubFailFast(std::uint32_t idx)
{
    if (idx < s_importCount)
    {
        auto& info = s_imports[idx];
        if (info.func)
            dll_trace("UNMOCKED IMPORT #%u: %s!%s", idx, info.dll ? info.dll : "?", info.func);
        else
            dll_trace("UNMOCKED IMPORT #%u: %s!#%u", idx, info.dll ? info.dll : "?", info.ord);
    }
    DebugBreak();
    TerminateProcess(GetCurrentProcess(), 1);
}

// =========================================================================
// Mock functions
// =========================================================================
extern "C" __declspec(dllexport) void* __cdecl MockAllocateMemory(
    size_t size, const char*, int, int, const char*, int)
{
    void* p = malloc(size);
    if (p) memset(p, 0, size);
    return p;
}

extern "C" __declspec(dllexport) void* __cdecl MockAllocateMemory2(
    size_t size)
{
    void* p = malloc(size);
    if (p) memset(p, 0, size);
    return p;
}

// =========================================================================
// Helpers
// =========================================================================
static int write_call_rel32(std::uint8_t* buf, const void* target)
{
    buf[0] = 0xE8;
    std::ptrdiff_t rel = static_cast<const std::uint8_t*>(target) - (buf + 5);
    *reinterpret_cast<std::int32_t*>(buf + 1) = static_cast<std::int32_t>(rel);
    return 5;
}

// =========================================================================
// IAT patching
// =========================================================================
static void patch_iat()
{
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(0x400000);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE)
    {
        dll_trace(" IAT: bad DOS magic 0x%04X at 0x400000\n", dos->e_magic);
        return;
    }
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS32*>(0x400000 + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE)
    {
        dll_trace(" IAT: bad NT signature\n");
        return;
    }

    DWORD importRva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    if (!importRva)
    {
        dll_trace(" IAT: no import directory\n");
        return;
    }

    // Count imports
    std::uint32_t total = 0;
    auto* desc = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(0x400000 + importRva);
    while (desc->Name || desc->FirstThunk)
    {
        auto* thunk = reinterpret_cast<IMAGE_THUNK_DATA32*>(0x400000 + desc->FirstThunk);
        while (thunk->u1.AddressOfData) { ++total; ++thunk; }
        ++desc;
    }

    if (total == 0)
    {
        dll_trace(" IAT: zero imports\n");
        return;
    }
    if (total > 4096)
    {
        dll_trace(" IAT: %u imports exceeds capacity 4096 — aborting\n", total);
        DebugBreak();
        TerminateProcess(GetCurrentProcess(), 1);
    }

    void* trampPage = VirtualAlloc(nullptr, total * 10 + 64, MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    if (!trampPage)
    {
        dll_trace(" IAT: VirtualAlloc trampoline failed\n");
        return;
    }
    auto* page = static_cast<std::uint8_t*>(trampPage);

    auto* bridge = page + total * 10;
    int blen = write_call_rel32(bridge, reinterpret_cast<void*>(StubFailFast));
    bridge[blen] = 0xCC;

    desc = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(0x400000 + importRva);
    std::uint32_t idx = 0;
    s_importCount = 0;

    while ((desc->Name || desc->FirstThunk) && idx < total)
    {
        const char* dllName = reinterpret_cast<const char*>(0x400000 + desc->Name);
        auto* orig = reinterpret_cast<IMAGE_THUNK_DATA32*>(0x400000 + desc->OriginalFirstThunk);
        auto* iat  = reinterpret_cast<IMAGE_THUNK_DATA32*>(0x400000 + desc->FirstThunk);

        while (orig->u1.AddressOfData)
        {
            ImportInfo info = {};
            info.dll  = dllName;
            info.slot = iat;
            if (orig->u1.Ordinal & IMAGE_ORDINAL_FLAG)
                info.ord = orig->u1.Ordinal & 0xFFFF;
            else
            {
                auto* bn = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(0x400000 + orig->u1.AddressOfData);
                info.func = reinterpret_cast<const char*>(bn->Name);
            }

            auto* tramp = page + idx * 10;
            tramp[0] = 0x68; // PUSH imm32
            *reinterpret_cast<std::uint32_t*>(tramp + 1) = idx;
            tramp[5] = 0xE9; // JMP rel32
            *reinterpret_cast<std::int32_t*>(tramp + 6) =
                static_cast<std::int32_t>(bridge - (tramp + 10));

            DWORD old = 0;
            VirtualProtect(iat, sizeof(void*), PAGE_READWRITE, &old);
            *reinterpret_cast<void**>(iat) = tramp;
            VirtualProtect(iat, sizeof(void*), old, &old);

            s_imports[s_importCount++] = info;
            ++idx; ++orig; ++iat;
        }
        ++desc;
    }
    dll_trace(" IAT: %u imports -> failfast\n", idx);
}

// =========================================================================
// Hook installation
// =========================================================================
static bool install_jmp_hook(std::uint32_t target_va, void* hookFn, const char* label)
{
    void* target = reinterpret_cast<void*>(target_va);
    DWORD old = 0;
    if (!VirtualProtect(target, 5, PAGE_EXECUTE_READWRITE, &old))
    {
        dll_trace(" HOOK %s: VirtualProtect failed\n", label);
        return false;
    }
    auto* code = static_cast<std::uint8_t*>(target);
    code[0] = 0xE9; // JMP rel32
    *reinterpret_cast<std::int32_t*>(code + 1) =
        static_cast<std::int32_t>(static_cast<std::uint8_t*>(hookFn) - (code + 5));
    VirtualProtect(target, 5, old, &old);
    dll_trace(" HOOK: %s\n", label);
    return true;
}

static void install_hooks()
{
    install_jmp_hook(0x004169E0, reinterpret_cast<void*>(MockAllocateMemory),  "AllocateMemory_4169E0");
    install_jmp_hook(0x00416720, reinterpret_cast<void*>(MockAllocateMemory2), "AllocateMemory_416720");
}

// ---- Memory verification: check VA has real code (not filler 0xCC) ----
static bool verify_code(std::uint32_t va, const char* label)
{
    auto* bytes = reinterpret_cast<const unsigned char*>(va);
    bool allCC = true;
    for (int i = 0; i < 16; ++i) { if (bytes[i] != 0xCC) { allCC = false; break; } }
    if (allCC)
    {
        dll_trace("VERIFY %s at 0x%08X: ALL 0xCC — NOT MAPPED!", label, va);
        return false;
    }
    dll_trace("VERIFY %s at 0x%08X: %02X %02X %02X %02X %02X %02X %02X %02X...",
              label, va,
              bytes[0], bytes[1], bytes[2], bytes[3],
              bytes[4], bytes[5], bytes[6], bytes[7]);
    return true;
}

// =========================================================================
// Call dump function + validate EASTL vector result
// =========================================================================
static DWORD WINAPI call_thread(LPVOID param)
{
    auto* cp = static_cast<CallPayload*>(param);
    using Fn = void(__fastcall*)(void*, std::uint32_t, std::uint32_t, std::uint32_t);

    std::uint32_t* v = reinterpret_cast<std::uint32_t*>(cp->this_ptr);
    dll_trace(" BEFORE: this=0x%08X [0]=0x%08X [1]=0x%08X [2]=0x%08X\n",
           cp->this_ptr, v[0], v[1], v[2]);

    dll_trace(" calling 0x%08X(this=0x%08X, arg0=%u)\n", cp->func_va, cp->this_ptr, cp->arg0);
    reinterpret_cast<Fn>(cp->func_va)(reinterpret_cast<void*>(cp->this_ptr), 0, cp->arg0, 0);
    dll_trace(" call returned\n");

    dll_trace(" AFTER:  this=0x%08X [0]=0x%08X [1]=0x%08X [2]=0x%08X\n",
           cp->this_ptr, v[0], v[1], v[2]);

    // Validate
    if (cp->arg0 == 0)
    {
        if (v[0] != 0 || v[1] != 0 || v[2] != 0)
        {
            dll_trace(" FAIL: arg0=0 but vector not all-zero\n");
            return 0xBAD;
        }
    }
    else
    {
        if (v[0] == 0)
        {
            dll_trace(" FAIL: begin is null\n");
            return 0xBAD;
        }
        if (v[1] < v[0])
        {
            dll_trace(" FAIL: end=0x%08X < begin=0x%08X\n", v[1], v[0]);
            return 0xBAD;
        }
        std::uint32_t minCap = v[0] + cp->arg0 * 4;
        if (v[2] < minCap)
        {
            dll_trace(" FAIL: capacity=0x%08X < needed=0x%08X\n", v[2], minCap);
            return 0xBAD;
        }
        dll_trace(" vector: size=%u capacity=%u\n", v[1] - v[0], v[2] - v[0]);
    }

    dll_trace(" VALIDATION PASSED\n");
    return 0xDA00;
}

// =========================================================================
// NativeInjectionEntryPoint — called by surrogate after LoadLibrary
// =========================================================================
extern "C" __declspec(dllexport) void __stdcall NativeInjectionEntryPoint(RemoteEntryInfo* info)
{
    dll_trace(" entry: host_pid=%u\n", info->host_pid);

    CallPayload payload = {};
    if (info->user_data && info->user_data_size >= sizeof(CallPayload))
        memcpy(&payload, info->user_data, sizeof(CallPayload));

    // Dump is already mapped — go straight to setup
    dll_trace(" patching IAT/hooks...\n");
    patch_iat();
    install_hooks();

    // Verify code at test addresses (must not be filler 0xCC)
    if (payload.func_va)  verify_code(payload.func_va,  "test1_func");
    if (payload.func2_va) verify_code(payload.func2_va, "test2_func");
    verify_code(0x0071C7C7, "crash_site");

    // Debugger attach point
    if (payload.debug)
    {
        dll_trace("========================================");
        dll_trace("PID=%u — attach debugger now", GetCurrentProcessId());
        dll_trace("========================================");
        fflush(stdout);
        while (!IsDebuggerPresent()) Sleep(100);
        dll_trace("debugger attached");
        DebugBreak();
    }

    // Test 1: EASTL vector (validate result)
    if (payload.func_va)
    {
        if (!payload.this_ptr)
        {
            void* mem = VirtualAlloc(nullptr, 4096, MEM_COMMIT, PAGE_READWRITE);
            if (mem) { memset(mem, 0, 4096); payload.this_ptr = static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(mem)); }
        }
        HANDLE h = CreateThread(nullptr, 0, call_thread, &payload, 0, nullptr);
        if (h) { WaitForSingleObject(h, INFINITE); CloseHandle(h); }
    }

    dll_trace("done");
    fflush(stdout);

    // Signal completion BEFORE crash test (so parent can proceed)
    if (payload.done_event_name[0])
    {
        HANDLE hDone = OpenEventW(EVENT_MODIFY_STATE, FALSE, payload.done_event_name);
        if (hDone) { SetEvent(hDone); CloseHandle(hDone); }
    }

    // Test 2: Crash repro (no validation, expect crash at 0x71C7C7)
    if (payload.func2_va)
    {
        dll_trace("crash test: calling 0x%08X(this=0x%08X)", payload.func2_va, payload.this2_ptr);
        // __thiscall with only this pointer → __fastcall with ecx=this
        reinterpret_cast<void(__fastcall*)(void*)>(payload.func2_va)(
            reinterpret_cast<void*>(payload.this2_ptr));
        dll_trace("crash test: returned (unexpected)");
    }

    Sleep(100); // let pipe flush before we potentially crash
}

// =========================================================================
BOOL WINAPI DllMain(HINSTANCE hInstance, DWORD reason, LPVOID)
{
    if (reason == DLL_PROCESS_ATTACH)
        DisableThreadLibraryCalls(hInstance);
    return TRUE;
}
