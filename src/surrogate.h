#pragma once

#include "snapshot.h"

#include <Windows.h>
#include <wil/resource.h>

#include <cstdint>
#include <string>
#include <vector>

namespace dumpreplay
{
    struct SurrogateResult
    {
        bool   launched       = false;
        bool   mapped         = false;
        std::uint64_t bytes_mapped = 0;
        std::vector<std::string> log;
        std::string error;

        wil::unique_handle hProcess;
        wil::unique_handle hThread;
        DWORD  dwProcessId = 0;
    };

    SurrogateResult launch_surrogate(const SnapshotSummary& summary,
                                     const wchar_t* surrogate_exe_path);

    bool map_dump_into_surrogate(SurrogateResult& res,
                                 const SnapshotSummary& summary,
                                 const wchar_t* dump_path);
}
