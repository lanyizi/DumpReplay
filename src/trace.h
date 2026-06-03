// trace.h — Timing trace utility for host process (std::format + std::chrono)

#pragma once

#include <chrono>
#include <format>
#include <iostream>
#include <utility>

inline const auto g_traceStart = std::chrono::steady_clock::now();

template <typename... Args>
void trace(std::format_string<Args...> fmt, Args&&... args)
{
    auto now = std::chrono::steady_clock::now();
    auto ms  = std::chrono::duration_cast<std::chrono::milliseconds>(now - g_traceStart).count();
    std::cerr << std::format("[{:>6}ms] ", ms)
              << std::format(fmt, std::forward<Args>(args)...) << std::endl;
}
