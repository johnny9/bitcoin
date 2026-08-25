// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit-license.php.

#include <clientversion.h>
#include <common/args.h>
#include <common/init.h>
#include <common/system.h>
#include <compat/compat.h>
#include <crypto/sha256.h>
#include <hash.h>
#include <kernel/utreexo/hash.h>
#include <kernel/utreexo/stump.h>
#include <node/utreexo/forest.h>
#include <node/utreexo/forest_store.h>
#include <random.h>
#include <tinyformat.h>
#include <uint256.h>
#include <univalue.h>
#include <util/byte_units.h>
#include <util/fs.h>
#include <util/strencodings.h>
#include <util/translation.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <exception>
#include <iostream>
#include <optional>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#ifndef WIN32
#include <sys/resource.h>
#endif

const TranslateFn G_TRANSLATION_FUN{nullptr};

namespace {

constexpr std::string_view COMPATIBILITY_PROFILE{"floresta-4056f7ec"};

struct TraceBlock {
    uint256 block_hash;
    std::vector<kernel::utreexo::Hash> deletions;
    std::vector<kernel::utreexo::Hash> additions;
};

uint64_t NextRandom(uint64_t& state)
{
    state += 0x9e3779b97f4a7c15ULL;
    uint64_t value{state};
    value = (value ^ (value >> 30)) * 0xbf58476d1ce4e5b9ULL;
    value = (value ^ (value >> 27)) * 0x94d049bb133111ebULL;
    return value ^ (value >> 31);
}

kernel::utreexo::Hash ReplayLeaf(uint64_t seed, uint64_t id)
{
    std::array<unsigned char, 16> preimage;
    for (size_t i{0}; i < 8; ++i) {
        preimage[i] = static_cast<unsigned char>(seed >> (8 * i));
        preimage[8 + i] = static_cast<unsigned char>(id >> (8 * i));
    }
    return kernel::utreexo::TaggedHash("UtreexoReplayLeafV1", preimage);
}

std::vector<TraceBlock> GenerateTrace(uint64_t seed, int blocks, uint256& checksum,
                                      uint64_t& additions, uint64_t& deletions,
                                      std::vector<kernel::utreexo::Hash>& final_live)
{
    uint64_t random_state{seed};
    uint64_t next_leaf{1};
    std::vector<kernel::utreexo::Hash> live;
    std::vector<TraceBlock> trace;
    trace.reserve(blocks);
    HashWriter digest;
    digest << uint32_t{1} << seed << blocks;

    for (int height{0}; height < blocks; ++height) {
        TraceBlock block{
            .block_hash = (HashWriter{} << seed << height).GetHash(),
            .deletions = {},
            .additions = {},
        };
        std::set<size_t> spent;
        if (live.size() > 64) {
            const size_t count{std::min<size_t>(
                1 + NextRandom(random_state) % 6, live.size() / 8)};
            while (spent.size() < count) {
                spent.insert(NextRandom(random_state) % live.size());
            }
            for (const size_t index : spent) block.deletions.push_back(live[index]);
        }

        const size_t created{4 + NextRandom(random_state) % 9};
        block.additions.reserve(created);
        for (size_t i{0}; i < created; ++i) {
            block.additions.push_back(ReplayLeaf(seed, next_leaf++));
        }

        for (auto it{spent.rbegin()}; it != spent.rend(); ++it) {
            live.erase(live.begin() + *it);
        }
        live.insert(live.end(), block.additions.begin(), block.additions.end());
        additions += block.additions.size();
        deletions += block.deletions.size();
        digest << block.block_hash << block.deletions << block.additions;
        trace.push_back(std::move(block));
    }
    checksum = digest.GetHash();
    final_live = std::move(live);
    return trace;
}

uint64_t PeakResidentBytes()
{
#ifndef WIN32
    struct rusage usage {};
    if (getrusage(RUSAGE_SELF, &usage) != 0) return 0;
#ifdef __APPLE__
    return usage.ru_maxrss;
#else
    return static_cast<uint64_t>(usage.ru_maxrss) * 1024;
#endif
#else
    return 0;
#endif
}

UniValue HashesToJSON(std::span<const kernel::utreexo::Hash> hashes)
{
    UniValue result(UniValue::VARR);
    for (const auto& hash : hashes) result.push_back(HexStr(hash));
    return result;
}

class RunDirectory
{
private:
    fs::path m_path;
    bool m_remove{false};

public:
    explicit RunDirectory(const fs::path& requested)
    {
        if (!requested.empty()) {
            m_path = requested;
            if (fs::exists(m_path)) {
                throw std::runtime_error{"-datadir must name a path that does not exist"};
            }
        } else {
            m_path = fs::temp_directory_path();
            m_path /= fs::PathFromString("bitcoin-utreexo-replay-" + GetRandHash().GetHex());
            m_remove = true;
        }
        if (!fs::create_directories(m_path)) {
            throw std::runtime_error{"cannot create replay benchmark directory"};
        }
    }

    ~RunDirectory()
    {
        if (!m_remove) return;
        std::error_code error;
        fs::remove_all(m_path, error);
    }

    const fs::path& Path() const { return m_path; }
    bool Kept() const { return !m_remove; }
};

void SetupArgs(ArgsManager& args)
{
    SetupHelpOptions(args);
    args.AddArg("-blocks=<n>", "Number of deterministic block deltas (default: 500)",
                ArgsManager::ALLOW_ANY | ArgsManager::DISALLOW_NEGATION, OptionsCategory::OPTIONS);
    args.AddArg("-seed=<n>", "Non-negative deterministic trace seed (default: 1)",
                ArgsManager::ALLOW_ANY | ArgsManager::DISALLOW_NEGATION, OptionsCategory::OPTIONS);
    args.AddArg("-cache=<n>", "Total Forest cache in MiB (default: 64)",
                ArgsManager::ALLOW_ANY | ArgsManager::DISALLOW_NEGATION, OptionsCategory::OPTIONS);
    args.AddArg("-writeback=<n>", "Dirty write-back budget in MiB (default: 0)",
                ArgsManager::ALLOW_ANY | ArgsManager::DISALLOW_NEGATION, OptionsCategory::OPTIONS);
    args.AddArg("-leafcache=<n>", "Leaf-position cache in MiB (default: 0)",
                ArgsManager::ALLOW_ANY | ArgsManager::DISALLOW_NEGATION, OptionsCategory::OPTIONS);
    args.AddArg("-record", "Use deferred-hashing record mode", ArgsManager::ALLOW_ANY,
                OptionsCategory::OPTIONS);
    args.AddArg("-verify", "Differentially verify every transition (default: 1)",
                ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    args.AddArg("-datadir=<path>",
                "Create and retain the benchmark Forest at this new path (default: temporary)",
                ArgsManager::ALLOW_ANY | ArgsManager::DISALLOW_NEGATION, OptionsCategory::OPTIONS);
}

int Run(const ArgsManager& args)
{
    const int64_t blocks_arg{args.GetIntArg("-blocks", 500)};
    const int64_t seed_arg{args.GetIntArg("-seed", 1)};
    const int64_t cache_mib{args.GetIntArg("-cache", 64)};
    const int64_t write_back_mib{args.GetIntArg("-writeback", 0)};
    const int64_t leaf_cache_mib{args.GetIntArg("-leafcache", 0)};
    if (blocks_arg <= 0 || blocks_arg > 1'000'000 || seed_arg < 0 ||
        cache_mib < 4 || cache_mib > 16'384 || write_back_mib < 0 || leaf_cache_mib < 0 ||
        write_back_mib > cache_mib / 4 || leaf_cache_mib > cache_mib / 4 - write_back_mib) {
        throw std::runtime_error{"invalid replay size or cache allocation"};
    }

    const int blocks{static_cast<int>(blocks_arg)};
    const uint64_t seed{static_cast<uint64_t>(seed_arg)};
    const size_t cache_bytes{static_cast<size_t>(cache_mib) * 1_MiB};
    const size_t write_back_bytes{static_cast<size_t>(write_back_mib) * 1_MiB};
    const size_t leaf_cache_bytes{static_cast<size_t>(leaf_cache_mib) * 1_MiB};
    const bool recording{args.GetBoolArg("-record", false)};
    const bool verify{args.GetBoolArg("-verify", true)};

    uint256 trace_checksum;
    uint64_t additions{0};
    uint64_t deletions{0};
    std::vector<kernel::utreexo::Hash> final_live;
    const std::vector<TraceBlock> trace{
        GenerateTrace(seed, blocks, trace_checksum, additions, deletions, final_live)};
    RunDirectory run_directory{args.GetPathArg("-datadir")};
    node::utreexo::ForestStore store{
        run_directory.Path(), cache_bytes, /*memory=*/false, /*wipe=*/true,
        node::utreexo::ForestStore::DEFAULT_UNDO_RETENTION,
        write_back_bytes, leaf_cache_bytes};
    if (const auto loaded{store.Load()}; !loaded) throw std::runtime_error{loaded.error()};
    if (recording) {
        if (const auto started{store.StartRecording()}; !started) {
            throw std::runtime_error{started.error()};
        }
    }

    node::utreexo::Forest oracle;
    auto started{std::chrono::steady_clock::now()};
    const std::clock_t cpu_started{std::clock()};
    for (int height{0}; height < blocks; ++height) {
        const TraceBlock& block{trace[height]};
        if (recording) {
            const auto applied{store.Record(
                block.block_hash, height, block.deletions, block.additions)};
            if (!applied) throw std::runtime_error{applied.error()};
        } else {
            const kernel::utreexo::Stump parent{store.GetStump()};
            const auto proof{store.Apply(
                block.block_hash, height, block.deletions, block.additions)};
            if (!proof) throw std::runtime_error{proof.error()};
            if (verify) {
                const auto expected{parent.Update(block.deletions, block.additions, *proof)};
                if (!expected || *expected != store.GetStump()) {
                    throw std::runtime_error{"proof-backed transition mismatch"};
                }
            }
        }
        if (verify && recording) {
            const auto modified{oracle.Modify(block.deletions, block.additions)};
            if (!modified || oracle.GetStump().num_leaves != store.GetNumLeaves()) {
                throw std::runtime_error{"record-mode differential transition mismatch"};
            }
        }
    }
    if (recording) {
        if (const auto finished{store.FinishRecording()}; !finished) {
            throw std::runtime_error{finished.error()};
        }
        if (verify && oracle.GetStump() != store.GetStump()) {
            throw std::runtime_error{"record-mode final state mismatch"};
        }
    } else if (const auto flushed{store.Flush()}; !flushed) {
        throw std::runtime_error{flushed.error()};
    }

    // Exercise a representative current-state proof after the replay has
    // reached a fully hashed, durable state. This makes proof latency and
    // read-amplification directly comparable between benchmark profiles.
    std::vector<kernel::utreexo::Hash> proof_sample;
    const size_t sample_size{std::min<size_t>(16, final_live.size())};
    proof_sample.reserve(sample_size);
    for (size_t i{0}; i < sample_size; ++i) {
        proof_sample.push_back(final_live[i * final_live.size() / sample_size]);
    }
    if (!proof_sample.empty()) {
        const auto proof{store.Prove(proof_sample)};
        if (!proof) {
            throw std::runtime_error{std::string{node::utreexo::ForestErrorString(proof.error())}};
        }
        if (verify && !store.GetStump().Verify(proof_sample, *proof)) {
            throw std::runtime_error{"final sample proof mismatch"};
        }
    }

    const double wall_seconds{std::chrono::duration<double>(
        std::chrono::steady_clock::now() - started).count()};
    const double cpu_seconds{static_cast<double>(std::clock() - cpu_started) / CLOCKS_PER_SEC};
    const auto state_digest{store.GetStump().StateDigest()};
    if (!state_digest) throw std::runtime_error{"invalid final Stump"};

    const node::utreexo::ForestStoreStats stats{store.GetStats()};
    UniValue result(UniValue::VOBJ);
    result.pushKV("benchmark", "utreexo_forest_replay");
    result.pushKV("source_revision", FormatFullVersion());
    result.pushKV("storage_format", node::utreexo::ForestStore::STORAGE_FORMAT);
    result.pushKV("trace_format", 1);
    result.pushKV("compatibility_profile", std::string{COMPATIBILITY_PROFILE});
    result.pushKV("scenario", recording ? "generated-record" : "generated-normal");
    result.pushKV("seed", seed);
    result.pushKV("trace_checksum", trace_checksum.GetHex());
    result.pushKV("blocks", blocks);
    result.pushKV("additions", additions);
    result.pushKV("deletions", deletions);
    result.pushKV("proof_sample_size", proof_sample.size());
    result.pushKV("verified", verify);
    result.pushKV("wall_seconds", wall_seconds);
    result.pushKV("cpu_seconds", cpu_seconds);
    result.pushKV("peak_rss_bytes", PeakResidentBytes());
    result.pushKV("blocks_per_second", blocks / wall_seconds);
    result.pushKV("additions_per_second", additions / wall_seconds);
    result.pushKV("deletions_per_second", deletions / wall_seconds);
    result.pushKV("state_digest", HexStr(*state_digest));
    result.pushKV("num_leaves", store.GetStump().num_leaves);
    result.pushKV("roots", HashesToJSON(store.GetStump().roots));

    UniValue cache(UniValue::VOBJ);
    cache.pushKV("total_bytes", cache_bytes);
    cache.pushKV("write_back_bytes", write_back_bytes);
    cache.pushKV("leaf_cache_bytes", leaf_cache_bytes);
    cache.pushKV("node_capacity", store.NodeCacheCapacity());
    cache.pushKV("leaf_capacity", store.LeafCacheCapacity());
    cache.pushKV("node_hits", stats.cache_hits);
    cache.pushKV("node_misses", stats.cache_misses);
    cache.pushKV("node_evictions", stats.cache_evictions);
    cache.pushKV("leaf_hits", stats.leaf_cache_hits);
    cache.pushKV("leaf_misses", stats.leaf_cache_misses);
    cache.pushKV("leaf_evictions", stats.leaf_cache_evictions);
    cache.pushKV("overlay_node_hits", stats.overlay_node_hits);
    cache.pushKV("overlay_leaf_hits", stats.overlay_leaf_hits);
    result.pushKV("cache", std::move(cache));

    UniValue io(UniValue::VOBJ);
    io.pushKV("node_reads", stats.node_db_reads);
    io.pushKV("leaf_reads", stats.leaf_db_reads);
    io.pushKV("node_write_requests", stats.node_write_requests);
    io.pushKV("leaf_write_requests", stats.leaf_write_requests);
    io.pushKV("node_writes", stats.node_writes);
    io.pushKV("leaf_writes", stats.leaf_writes);
    io.pushKV("node_writes_coalesced", stats.node_writes_coalesced);
    io.pushKV("leaf_writes_coalesced", stats.leaf_writes_coalesced);
    io.pushKV("leaf_create_spend_elisions", stats.leaf_create_spend_elisions);
    io.pushKV("write_batches", stats.write_batches);
    io.pushKV("sync_batches", stats.sync_batches);
    io.pushKV("write_stalls", stats.write_stalls);
    io.pushKV("db_write_total_us", stats.db_write_total_us);
    io.pushKV("db_write_p50_us", stats.db_write_p50_us);
    io.pushKV("db_write_p95_us", stats.db_write_p95_us);
    io.pushKV("db_write_max_us", stats.db_write_max_us);
    io.pushKV("compaction_total_us", stats.compaction_total_us);
    io.pushKV("compaction_read_bytes", stats.compaction_read_bytes);
    io.pushKV("compaction_write_bytes", stats.compaction_write_bytes);
    result.pushKV("io", std::move(io));

    UniValue overlay(UniValue::VOBJ);
    overlay.pushKV("peak_bytes", stats.overlay_peak_bytes);
    overlay.pushKV("budget_bytes", stats.overlay_budget_bytes);
    overlay.pushKV("flushes", stats.overlay_flushes);
    overlay.pushKV("budget_flushes", stats.overlay_budget_flushes);
    overlay.pushKV("durability_flushes", stats.overlay_durability_flushes);
    overlay.pushKV("record_flushes", stats.overlay_record_flushes);
    overlay.pushKV("durability_barriers", stats.durability_barriers);
    overlay.pushKV("blocks_flushed", stats.overlay_blocks_flushed);
    overlay.pushKV("logical_height", stats.logical_height);
    overlay.pushKV("flushed_height", stats.flushed_height);
    overlay.pushKV("durable_height", stats.durable_height);
    overlay.pushKV("max_durable_gap", stats.max_durable_gap);
    result.pushKV("overlay", std::move(overlay));

    UniValue latency(UniValue::VOBJ);
    latency.pushKV("apply_calls", stats.apply_calls);
    latency.pushKV("apply_total_us", stats.apply_total_us);
    latency.pushKV("apply_max_us", stats.apply_max_us);
    latency.pushKV("modify_calls", stats.modify_calls);
    latency.pushKV("modify_total_us", stats.modify_total_us);
    latency.pushKV("modify_max_us", stats.modify_max_us);
    latency.pushKV("proof_calls", stats.proof_calls);
    latency.pushKV("proof_failures", stats.proof_failures);
    latency.pushKV("proof_total_us", stats.proof_total_us);
    latency.pushKV("proof_p50_us", stats.proof_p50_us);
    latency.pushKV("proof_p95_us", stats.proof_p95_us);
    latency.pushKV("proof_max_us", stats.proof_max_us);
    latency.pushKV("record_calls", stats.record_calls);
    latency.pushKV("record_total_us", stats.record_total_us);
    latency.pushKV("record_max_us", stats.record_max_us);
    latency.pushKV("hash_all_calls", stats.hash_all_calls);
    latency.pushKV("hash_all_nodes", stats.hash_all_nodes);
    latency.pushKV("hash_all_total_us", stats.hash_all_total_us);
    latency.pushKV("hash_all_max_us", stats.hash_all_max_us);
    result.pushKV("latency_us", std::move(latency));

    UniValue storage(UniValue::VOBJ);
    storage.pushKV("nodes", store.NodeCount());
    storage.pushKV("live_leaves", store.LeafCount());
    storage.pushKV("disk_bytes", stats.disk_bytes);
    storage.pushKV("leveldb_memory_bytes", stats.db_memory_bytes);
    storage.pushKV("table_files", stats.leveldb_files);
    storage.pushKV("table_bytes", stats.leveldb_table_bytes);
    storage.pushKV("retained", run_directory.Kept());
    if (run_directory.Kept()) storage.pushKV("path", fs::PathToString(run_directory.Path()));
    result.pushKV("storage", std::move(storage));

    std::cout << result.write(2) << '\n';
    return EXIT_SUCCESS;
}

} // namespace

MAIN_FUNCTION
{
    SetupEnvironment();
    RandomInit();
    SHA256AutoDetect();
    try {
        ArgsManager args;
        SetupArgs(args);
        std::string error;
        if (!args.ParseParameters(argc, argv, error)) {
            tfm::format(std::cerr, "Error parsing command line arguments: %s\n", error);
            return EXIT_FAILURE;
        }
        if (HelpRequested(args)) {
            std::cout << "Usage: utreexo_replay_bench [options]\n\n"
                      << args.GetHelpMessage();
            return EXIT_SUCCESS;
        }
        return Run(args);
    } catch (const std::exception& e) {
        tfm::format(std::cerr, "Error: %s\n", e.what());
        return EXIT_FAILURE;
    }
}
