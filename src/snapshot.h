#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace dumpreplay
{
    inline constexpr std::uint32_t kSnapshotSchemaVersion = 1;

    struct StreamSummary
    {
        std::uint32_t type = 0;
        std::uint32_t size = 0;
        std::uint32_t rva = 0;
        std::string name;
    };

    struct ModuleSummary
    {
        std::string name;
        std::uint64_t base = 0;
        std::uint32_t size = 0;
        std::uint32_t checksum = 0;
        std::uint32_t timestamp = 0;
    };

    struct ThreadSummary
    {
        std::uint32_t id = 0;
        std::uint64_t teb = 0;
        std::uint64_t stack_start = 0;
        std::uint64_t stack_end = 0;
        std::uint32_t context_size = 0;
        std::uint32_t context_rva = 0;
        std::optional<std::uint64_t> ip;
        std::optional<std::uint64_t> sp;
        std::optional<std::uint64_t> bp;
        std::optional<std::uint64_t> ax;
    };

    struct Memory64RangeSummary
    {
        std::uint64_t start = 0;
        std::uint64_t size = 0;
        std::uint64_t data_rva = 0;
    };

    struct SnapshotSummary
    {
        std::uint32_t schema_version = kSnapshotSchemaVersion;
        std::string dump_path;
        std::uint32_t signature = 0;
        std::uint32_t version = 0;
        std::uint32_t stream_count = 0;
        std::uint32_t directory_rva = 0;
        std::uint32_t checksum = 0;
        std::uint32_t timestamp = 0;
        std::uint64_t flags = 0;
        std::optional<std::string> system_architecture;
        std::optional<std::uint32_t> system_major_version;
        std::optional<std::uint32_t> system_minor_version;
        std::optional<std::uint32_t> system_build_number;
        std::vector<StreamSummary> streams;
        std::vector<ModuleSummary> modules;
        std::vector<ThreadSummary> threads;
        std::vector<Memory64RangeSummary> memory64_ranges;
        std::optional<std::uint32_t> exception_thread_id;
        std::optional<std::uint32_t> exception_code_value;
        std::optional<std::uint64_t> exception_address;
    };

} // namespace dumpreplay