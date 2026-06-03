#include "surrogate.h"
#include "trace.h"

#include <Windows.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sstream>
#include <vector>

namespace dumpreplay
{
    static std::string hex_u64(std::uint64_t v)
    {
        std::ostringstream oss;
        oss << "0x" << std::hex << std::uppercase << v;
        return oss.str();
    }

    // ---- helper ----
    static void terminate_process(SurrogateResult& res)
    {
        if (res.hProcess)
            TerminateProcess(res.hProcess.get(), 1);
        res.hProcess.reset();
        res.hThread.reset();
    }

    // ===================================================================
    // 1. launch_surrogate — create suspended process, verify filler
    // ===================================================================
    SurrogateResult launch_surrogate(const SnapshotSummary& summary,
                                     const wchar_t* surrogate_exe_path)
    {
        SurrogateResult res;

        STARTUPINFOW si = {sizeof(si)};
        PROCESS_INFORMATION pi = {};
        if (!CreateProcessW(surrogate_exe_path, nullptr, nullptr, nullptr, FALSE,
                            CREATE_SUSPENDED, nullptr, nullptr, &si, &pi))
        {
            res.error = "CreateProcess failed: " + std::to_string(GetLastError());
            return res;
        }
        res.launched = true;
        res.hProcess.reset(pi.hProcess);
        res.hThread.reset(pi.hThread);
        res.dwProcessId = pi.dwProcessId;
        res.log.push_back("surrogate launched (PID=" + std::to_string(pi.dwProcessId) + ")");

        // Verify filler covers the target module range
        if (!summary.modules.empty())
        {
            const auto& mod = summary.modules[0];
            std::uint64_t mbase = mod.base;
            std::uint64_t mend  = mod.base + mod.size;

            auto verify_cc = [&](std::uint64_t va, const char* label) -> bool
            {
                unsigned char buf[16] = {};
                SIZE_T nread = 0;
                if (!ReadProcessMemory(res.hProcess.get(), reinterpret_cast<LPCVOID>(va), buf, sizeof(buf), &nread) ||
                    nread < sizeof(buf))
                {
                    res.error = std::string("ReadProcessMemory failed at ") + label + " " + hex_u64(va);
                    return false;
                }
                for (int i = 0; i < 16; ++i)
                    if (buf[i] != 0xCC)
                    {
                        res.error = std::string("filler not intact at ") + label + " " + hex_u64(va);
                        return false;
                    }
                return true;
            };

            if (!verify_cc(mbase, "module_base") || !verify_cc(mend - 16, "module_end-16"))
            {
                terminate_process(res);
                return res;
            }
            res.log.push_back("filler verified at target module [" +
                              hex_u64(mbase) + ", " + hex_u64(mend) + ")");
        }

        // Handles remain open; process stays suspended
        return res;
    }

    // ===================================================================
    // 2. map_dump_into_surrogate — map main module + memory64 ranges
    //    Skips any address already in use (protects surrogate code, stacks, system DLLs)
    // ===================================================================
    bool map_dump_into_surrogate(SurrogateResult& res,
                                 const SnapshotSummary& summary,
                                 const wchar_t* dump_path)
    {
        if (!res.hProcess) { res.error = "no process"; return false; }

        // Get allocation granularity (typically 64 KB) — VirtualAllocEx addresses must be aligned
        SYSTEM_INFO sysInfo{};
        GetSystemInfo(&sysInfo);
        const std::uint64_t kAllocGran = sysInfo.dwAllocationGranularity;
        const std::uint64_t kAllocMask = kAllocGran - 1;

        // ---- Collect surrogate's own committed/reserved regions (stacks, code, system DLLs) ----
        struct OwnedRange { std::uint64_t start; std::uint64_t end; DWORD state; DWORD type; };
        std::vector<OwnedRange> owned;

        // Walk the entire 4 GB user address space (32-bit LARGEADDRESSAWARE on 64-bit OS)
        std::uint64_t cursor = 0;
        while (cursor < 0xFFFFFFFFULL)
        {
            MEMORY_BASIC_INFORMATION mbi{};
            SIZE_T vqResult = VirtualQueryEx(res.hProcess.get(),
                reinterpret_cast<LPCVOID>(static_cast<std::uintptr_t>(cursor)),
                &mbi, sizeof(mbi));
            if (!vqResult)
            {
                DWORD vqErr = GetLastError();
                if (vqErr != ERROR_INVALID_PARAMETER)
                    res.log.push_back("VirtualQueryEx failed at " + hex_u64(cursor) + " err=" + std::to_string(vqErr));
                break;
            }
            if (mbi.RegionSize == 0)
            {
                res.log.push_back("VirtualQueryEx returned RegionSize=0 at " + hex_u64(cursor) + " — aborting scan");
                break;
            }
            std::uint64_t regionEnd = (reinterpret_cast<std::uint64_t>(mbi.BaseAddress) & 0xFFFFFFFFULL) + mbi.RegionSize;
            if (regionEnd <= cursor)
            {
                res.log.push_back("scan stalled at " + hex_u64(cursor) + " regionEnd=" + hex_u64(regionEnd));
                break;
            }
            if (mbi.State == MEM_COMMIT || mbi.State == MEM_RESERVE)
            {
                std::uint64_t start = reinterpret_cast<std::uint64_t>(mbi.BaseAddress) & 0xFFFFFFFFULL;
                std::uint64_t end   = start + mbi.RegionSize;
                bool isMainMod = !summary.modules.empty() &&
                    (start >= summary.modules[0].base && start < summary.modules[0].base + summary.modules[0].size);
                if (!isMainMod)
                    owned.push_back({ start, end, mbi.State, mbi.Type });
            }
            cursor = regionEnd;
        }

        // Log owned regions (sorted by start address)
        res.log.push_back("surrogate owns " + std::to_string(owned.size()) + " committed/reserved regions:");
        auto type_name = [](DWORD t) -> const char* {
            switch (t) {
            case MEM_IMAGE:   return "IMAGE";
            case MEM_MAPPED:  return "MAPPED";
            case MEM_PRIVATE: return "PRIVATE";
            default:          return "?";
            }
        };
        auto state_name = [](DWORD s) -> const char* { return s == MEM_COMMIT ? "COMMIT" : "RESERVE"; };
        std::sort(owned.begin(), owned.end(),
                  [](const OwnedRange& a, const OwnedRange& b) { return a.start < b.start; });
        for (const auto& o : owned)
        {
            std::uint64_t kb = (o.end - o.start) / 1024;
            char buf[128];
            sprintf_s(buf, "  [0x%08llX-0x%08llX] %5llu KB %s %s",
                      o.start, o.end, kb, state_name(o.state), type_name(o.type));
            res.log.push_back(buf);
        }

        // ---- Map main module (overwrite filler at 0x400000) ----
        if (!summary.modules.empty())
        {
            const auto& mod = summary.modules[0];
            std::uint64_t mbase = mod.base;
            std::size_t   msize = static_cast<std::size_t>(mod.size);

            DWORD old = 0;
            if (!VirtualProtectEx(res.hProcess.get(), reinterpret_cast<LPVOID>(mbase), msize, PAGE_READWRITE, &old))
            {
                res.error = "VirtualProtectEx failed for main module at " + hex_u64(mbase);
                return false;
            }

            std::ifstream dump(dump_path, std::ios::binary);
            std::size_t written = 0;
            for (const auto& r : summary.memory64_ranges)
            {
                std::uint64_t rs = r.start & 0xFFFFFFFFULL;
                if (rs + r.size <= mbase || rs >= mbase + msize) continue;
                std::uint64_t ovs = std::max(rs, mbase);
                std::uint64_t ove = std::min(rs + r.size, mbase + msize);
                std::size_t   sz  = static_cast<std::size_t>(ove - ovs);
                std::vector<char> buf(sz);
                dump.seekg(static_cast<std::streamoff>(r.data_rva + (ovs - rs)), std::ios::beg);
                dump.read(buf.data(), sz);
                SIZE_T nw = 0;
                WriteProcessMemory(res.hProcess.get(), reinterpret_cast<LPVOID>(ovs), buf.data(), sz, &nw);
                written += nw;
            }

            VirtualProtectEx(res.hProcess.get(), reinterpret_cast<LPVOID>(mbase), msize, PAGE_EXECUTE_READWRITE, &old);
            res.bytes_mapped += msize;
            res.log.push_back("mapped main module " + mod.name + " at " + hex_u64(mbase) +
                              " (" + std::to_string(written) + " bytes)");
        }

        std::uint64_t failedCount = 0;
        std::uint64_t skippedBytes = 0;
        std::uint64_t failedBytes = 0;
        std::vector<std::string> failedRanges;

        // Track our own successful allocations for reuse
        struct OurMapping { std::uint64_t start = 0; std::uint64_t end = 0; bool used = false; };
        std::vector<OurMapping> ourMappings;

        auto is_our_mapping = [&](std::uint64_t addr) -> OurMapping*
        {
            for (auto& m : ourMappings)
                if (addr >= m.start && addr < m.end) return &m;
            return nullptr;
        };

        auto record_mapping = [&](std::uint64_t start, std::uint64_t end)
        {
            // Each allocation is tracked independently so unused blocks
            // can be freed individually — no merging.
            ourMappings.push_back({ start, end });
        };

        // Allocate at a fixed address and record the exact block.
        // Returns nullptr on failure, non-null on success.
        auto alloc_and_record = [&](std::uint64_t addr, std::size_t sz) -> void*
        {
            void* result = VirtualAllocEx(res.hProcess.get(), reinterpret_cast<LPVOID>(addr), sz,
                                          MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            if (!result) return nullptr;
            record_mapping(addr, addr + sz);
            return result;
        };

        // pre-allocate the entire address space in 64KB granularity blocks
        {
            std::uint64_t preAllocOk = 0, preAllocFail = 0;
            for (cursor = 0; cursor < 0xFFFFFFFFULL; cursor += kAllocGran)
            {
                if (alloc_and_record(cursor, kAllocGran))
                    ++preAllocOk;
                else
                    ++preAllocFail;
            }
            res.log.push_back("pre-alloc: " + std::to_string(preAllocOk) + " blocks ok, "
                              + std::to_string(preAllocFail) + " failed");
        }

        // Stats for VirtualFree failures
        std::uint64_t vfFailedCount = 0;
        std::uint64_t vfFailedBytes = 0;
        std::uint64_t usedCount = 0;
        std::uint64_t freedCount = 0;

        // ---- Map remaining memory64 ranges (partial mapping: skip only overlapping sub-ranges) ----
        auto find_overlapping_owned = [&](std::uint64_t start, std::uint64_t end) -> std::vector<OwnedRange>
        {
            std::vector<OwnedRange> result;
            for (const auto& o : owned)
                if (start < o.end && end > o.start)
                    result.push_back(o);
            std::sort(result.begin(), result.end(),
                      [](const OwnedRange& a, const OwnedRange& b) { return a.start < b.start; });
            return result;
        };

        auto try_map_subrange = [&](std::uint64_t subStart, std::size_t subSz,
                                     std::uint64_t dumpOff, std::ifstream& dump,
                                     std::uint64_t dumpOrigin)
        {
            std::uint64_t subEnd = subStart + subSz;

            // Walk ourMappings to cover the entire sub-range (may span multiple blocks)
            std::uint64_t mappedBytes = 0;
            std::uint64_t gapBytes = 0;
            std::uint64_t cursor = subStart;
            while (cursor < subEnd)
            {
                OurMapping* m = is_our_mapping(cursor);
                if (!m)
                {
                    // Gap: find next mapping or end of sub-range
                    // Report the gap and advance
                    std::uint64_t gapEnd = subEnd;
                    for (const auto& om : ourMappings)
                        if (om.start > cursor && om.start < gapEnd)
                            gapEnd = om.start;
                    std::uint64_t gapSz = gapEnd - cursor;
                    gapBytes += gapSz;
                    cursor = gapEnd;
                    continue;
                }
                // Found a mapping: write data into the overlapping portion
                std::uint64_t chunkEnd = (m->end < subEnd) ? m->end : subEnd;
                std::size_t chunkSz = static_cast<std::size_t>(chunkEnd - cursor);
                std::vector<char> buf(chunkSz);
                dump.seekg(static_cast<std::streamoff>(dumpOff + (cursor - subStart)), std::ios::beg);
                dump.read(buf.data(), chunkSz);
                SIZE_T nw = 0;
                if (WriteProcessMemory(res.hProcess.get(), reinterpret_cast<LPVOID>(cursor), buf.data(), chunkSz, &nw) && nw == chunkSz)
                {
                    m->used = true;
                    res.bytes_mapped += nw;
                    mappedBytes += nw;
                }
                else
                {
                    // Write failed but we'll still report at the end
                    gapBytes += chunkSz;
                }
                cursor = chunkEnd;
            }

            if (mappedBytes > 0 && gapBytes == 0)
            {
                return; // fully mapped
            }

            // Partial or full failure
            ++failedCount;
            failedBytes += (subSz - mappedBytes);
            char e[256];
            if (mappedBytes > 0)
                sprintf_s(e, "dump 0x%08llX sub 0x%08llX sz 0x%05zX: +0x%llX mapped, -0x%llX gap", dumpOrigin, subStart, subSz, mappedBytes, gapBytes);
            else
                sprintf_s(e, "dump 0x%08llX sub 0x%08llX sz 0x%05zX: no pre-alloc coverage", dumpOrigin, subStart, subSz);
            failedRanges.push_back(e);
        };

        // Open dump file once for all ranges
        std::ifstream dump(dump_path, std::ios::binary);

        for (const auto& r : summary.memory64_ranges)
        {
            std::uint64_t start = r.start & 0xFFFFFFFFULL;
            std::size_t   sz    = static_cast<std::size_t>(r.size);
            if (sz == 0) continue;

            // Skip main module range (already mapped above)
            if (!summary.modules.empty())
            {
                auto& mod = summary.modules[0];
                if (start >= mod.base && start + sz <= mod.base + mod.size) continue;
            }

            // Find surrogate-owned ranges that overlap with this dump range
            std::uint64_t end = start + sz;
            auto overlaps = find_overlapping_owned(start, end);

            // Map sub-ranges between owned regions
            std::uint64_t cursor = start;
            for (const auto& o : overlaps)
            {
                if (cursor < o.start)
                    try_map_subrange(cursor, static_cast<std::size_t>(o.start - cursor),
                                     r.data_rva + (cursor - start), dump, start);
                skippedBytes += (std::min(o.end, end) - std::max(o.start, cursor));
                cursor = std::max(cursor, o.end);
            }

            // Map the remaining tail after last owned region
            if (cursor < end)
                try_map_subrange(cursor, static_cast<std::size_t>(end - cursor),
                                 r.data_rva + (cursor - start), dump, start);
        }

        // free all unused our mappings to release address space
        for (const auto& m : ourMappings)
        {
            if (m.used)
            {
                ++usedCount;
                continue;
            }
            if (!VirtualFreeEx(res.hProcess.get(), reinterpret_cast<LPVOID>(m.start), 0, MEM_RELEASE))
            {
                ++vfFailedCount;
                vfFailedBytes += (m.end - m.start);
            }
            else
            {
                ++freedCount;
            }
        }
        res.log.push_back("ourMappings: " + std::to_string(ourMappings.size()) + " blocks, "
                          + std::to_string(usedCount) + " used, "
                          + std::to_string(freedCount) + " freed"
                          + (vfFailedCount ? (", " + std::to_string(vfFailedCount) + " free-fail") : ""));

        // Compute surrogate's own memory footprint
        std::uint64_t ownedBytes = 0;
        for (const auto& o : owned) ownedBytes += (o.end - o.start);

        if (skippedBytes)
            res.log.push_back("skipped " + std::to_string(skippedBytes / 1024) + " KB (overlap with surrogate's "
                              + std::to_string(ownedBytes / 1024) + " KB own memory)");
        if (failedCount)
        {
            res.log.push_back("map_dump: " + std::to_string(failedCount) + " sub-ranges failed ("
                              + std::to_string(failedBytes / 1024) + " KB)");
            for (const auto& s : failedRanges)
                res.log.push_back("  " + s);
        }
        if (vfFailedCount)
        {
            res.log.push_back("VirtualFree failures: " + std::to_string(vfFailedCount)
                              + " blocks, " + std::to_string(vfFailedBytes / 1024) + " KB");
        }

        // Verify main thread stack is mapped
        if (!summary.threads.empty())
        {
            const auto& mainThread = summary.threads[0];
            std::uint64_t stackBase = mainThread.stack_start & 0xFFFFFFFFULL;
            std::uint64_t stackSize = mainThread.stack_end - mainThread.stack_start;

            // Check if stack base is within any mapped memory64 range
            bool stackMapped = false;
            for (const auto& r : summary.memory64_ranges)
            {
                std::uint64_t rs = r.start & 0xFFFFFFFFULL;
                if (stackBase >= rs && stackBase < rs + r.size)
                {
                    stackMapped = true;
                    break;
                }
            }

            if (!stackMapped)
            {
                // Try VirtualQueryEx as fallback (might be covered by module range)
                MEMORY_BASIC_INFORMATION mbi{};
                if (VirtualQueryEx(res.hProcess.get(), reinterpret_cast<LPCVOID>(static_cast<std::uintptr_t>(stackBase)),
                                   &mbi, sizeof(mbi)) && mbi.State == MEM_COMMIT)
                {
                    stackMapped = true;
                }
            }

            if (!stackMapped)
            {
                res.error = "main thread stack not mapped: [" + hex_u64(stackBase) +
                            ", " + hex_u64(stackBase + stackSize) + ")";
                return false;
            }
            res.log.push_back("stack verified for thread " + std::to_string(mainThread.id) +
                              " at [" + hex_u64(stackBase) + ", " + hex_u64(stackBase + stackSize) + ")");
        }

        res.mapped = true;

        // Verify: mapped + skipped + failed should approximate total dump memory
        std::uint64_t totalDumpBytes = 0;
        for (const auto& r : summary.memory64_ranges)
            totalDumpBytes += r.size & 0xFFFFFFFFULL;
        res.log.push_back("mapped " + std::to_string(res.bytes_mapped / (1024*1024)) + " MB / total dump "
                          + std::to_string(totalDumpBytes / (1024*1024)) + " MB"
                          + " (skipped=" + std::to_string(skippedBytes / 1024) + " KB"
                          + " failed=" + std::to_string(failedBytes / 1024) + " KB"
                          + " main-module=" + std::to_string(summary.modules.empty() ? 0ULL : summary.modules[0].size / (1024*1024)) + " MB)");
        return true;
    }

} // namespace dumpreplay