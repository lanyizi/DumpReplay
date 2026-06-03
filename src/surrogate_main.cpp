// surrogate_main.cpp — Minimal surrogate (kernel32 only, NO CRT).
// Entry: mainCRTStartup — connects to fixed pipe, reads payload, loads StubDll,
// spawns worker thread to call entry, then main thread suspends permanently.

#include <Windows.h>

// ---- RTC stubs for Debug builds ----
// /NODEFAULTLIB excludes the CRT, but Debug builds inject /RTC1 calls.
// Provide empty implementations so the linker doesn't fail.
extern "C"
{
    void __cdecl _RTC_InitBase(void) { }
    void __cdecl _RTC_Shutdown(void) { }
    void __fastcall _RTC_CheckStackVars(void*, unsigned int) { }

    // _RTC_CheckEsp is a special intrinsic — the compiler inserts an
    // undefined external to force linking the CRT's version.
    // We define a dummy with the right decorated name.
    void __cdecl _RTC_CheckEsp(void) { }
}

#pragma pack(push, 1)
struct CallPayload
{
    unsigned int func_va;
    unsigned int this_ptr;
    unsigned int arg0;
    unsigned int func2_va;
    unsigned int this2_ptr;
    unsigned int debug;
    wchar_t      event_name[64];
    wchar_t      done_event_name[64];
};

struct PipeResult
{
    unsigned int error_code;
    unsigned int last_error;
    char         message[256];
};
#pragma pack(pop)

struct RemoteEntryInfo
{
    unsigned int host_pid;
    const char*  user_data;
    unsigned int user_data_size;
};

typedef void(__stdcall* NativeEntryFn)(RemoteEntryInfo*);

struct WorkerContext
{
    HANDLE        pipe;
    HMODULE       dll;
    NativeEntryFn entry;
    CallPayload   payload;
};

static void write_error(HANDLE pipe, unsigned int code, unsigned int le, const char* msg)
{
    PipeResult r;
    r.error_code = code;
    r.last_error = le;
    if (msg) { char* d = r.message; while (*msg && (d - r.message) < 255) *d++ = *msg++; *d = 0; }
    else { r.message[0] = 0; }
    DWORD w = 0;
    WriteFile(pipe, &r, sizeof(r), &w, 0);
}

static DWORD __stdcall WorkerThreadProc(void* param)
{
    WorkerContext* ctx = (WorkerContext*)param;

    RemoteEntryInfo info;
    info.host_pid = GetCurrentProcessId();
    info.user_data = (const char*)&ctx->payload;
    info.user_data_size = sizeof(ctx->payload);
    ctx->entry(&info);

    PipeResult ok;
    ok.error_code = 0;
    ok.last_error = 0;
    ok.message[0] = 'o'; ok.message[1] = 'k'; ok.message[2] = 0;
    DWORD w = 0;
    WriteFile(ctx->pipe, &ok, sizeof(ok), &w, 0);
    CloseHandle(ctx->pipe);
    return 0;
}

void __cdecl mainCRTStartup()
{
    const wchar_t* pipeName = L"\\\\.\\pipe\\DumpReplayPipe";

    HANDLE hEvent = OpenEventW
    (
        SYNCHRONIZE,
        FALSE,
        L"DumpReplaySurrogateRun1"
    );
    if (hEvent == INVALID_HANDLE_VALUE) { ExitProcess(1); return; }
    DWORD result = WaitForSingleObject(hEvent, INFINITE);
    CloseHandle(hEvent);
    if (result != WAIT_OBJECT_0)
    {   
        ExitProcess(1);
        return;
    }

    if (IsDebuggerPresent())
    {
        OutputDebugStringW(L"Surrogate: Debugger detected at startup\n");
        DebugBreak();
    }

    HANDLE hPipe = CreateFileW(pipeName, GENERIC_READ | GENERIC_WRITE, 0, 0, OPEN_EXISTING, 0, 0);
    if (hPipe == INVALID_HANDLE_VALUE) { ExitProcess(2); return; }

    CallPayload payload;
    DWORD nread = 0;
    if (!ReadFile(hPipe, &payload, sizeof(payload), &nread, 0) || nread != sizeof(payload))
    {
        write_error(hPipe, 4, GetLastError(), "ReadFile payload failed");
        CloseHandle(hPipe);
        ExitProcess(4);
        return;
    }

    wchar_t dllPath[MAX_PATH];
    GetModuleFileNameW(0, dllPath, MAX_PATH);
    wchar_t* slash = dllPath;
    for (wchar_t* p = dllPath; *p; ++p) if (*p == L'\\') slash = p;
    wchar_t* dst = slash + 1;
    const wchar_t* src = L"StubDll.dll";
    while (*src) *dst++ = *src++;
    *dst = 0;

    HMODULE hDll = LoadLibraryW(dllPath);
    if (!hDll)
    {
        write_error(hPipe, 5, GetLastError(), "LoadLibrary StubDll failed");
        CloseHandle(hPipe);
        ExitProcess(5);
        return;
    }

    NativeEntryFn entry = (NativeEntryFn)GetProcAddress(hDll, "_NativeInjectionEntryPoint@4");
    if (!entry)
    {
        write_error(hPipe, 6, GetLastError(), "GetProcAddress failed");
        CloseHandle(hPipe);
        ExitProcess(6);
        return;
    }

    WorkerContext ctx = { hPipe, hDll, entry, payload };

    HANDLE hWorker = CreateThread(0, 0, WorkerThreadProc, &ctx, 0, 0);
    if (!hWorker)
    {
        write_error(hPipe, 7, GetLastError(), "CreateThread failed");
        CloseHandle(hPipe);
        ExitProcess(7);
        return;
    }
    CloseHandle(hWorker);

    SuspendThread(GetCurrentThread());
}
