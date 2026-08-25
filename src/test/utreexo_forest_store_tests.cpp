// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit-license.php.

#include <crypto/sha256.h>
#include <dbwrapper.h>
#include <kernel/utreexo/hash.h>
#include <kernel/utreexo/stump.h>
#include <node/utreexo/forest.h>
#include <node/utreexo/forest_store.h>
#include <serialize.h>
#include <test/util/json.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <univalue.h>
#include <util/byte_units.h>
#include <util/strencodings.h>

#include <algorithm>
#include <array>
#include <cstdlib>
#include <cstdint>
#include <fstream>
#include <iterator>
#include <memory>
#include <set>
#include <span>
#include <string>
#include <vector>

#include <boost/test/unit_test.hpp>

namespace {

constexpr uint8_t TEST_DB_METADATA{'M'};
constexpr uint8_t TEST_DB_NODE{'N'};
constexpr uint8_t TEST_DB_LEAF{'L'};

struct StoredMetadata {
    uint256 block_hash;
    int height{-1};
    uint64_t num_leaves{0};
    uint64_t live_leaves{0};
    uint64_t node_count{0};
    uint64_t next_node_id{1};
    std::vector<uint64_t> roots;
    std::vector<kernel::utreexo::Hash> root_hashes;
    std::vector<uint256> undo_hashes;

    SERIALIZE_METHODS(StoredMetadata, obj)
    {
        READWRITE(obj.block_hash, obj.height, obj.num_leaves, obj.live_leaves,
                  obj.node_count, obj.next_node_id, obj.roots, obj.root_hashes,
                  obj.undo_hashes);
    }
};

kernel::utreexo::Hash LeafHash(uint8_t value)
{
    kernel::utreexo::Hash hash;
    CSHA256().Write(&value, 1).Finalize(hash.data());
    return hash;
}

kernel::utreexo::Hash LeafHash64(uint64_t value)
{
    std::array<unsigned char, 8> bytes;
    for (size_t i{0}; i < bytes.size(); ++i) {
        bytes[i] = static_cast<unsigned char>(value >> (i * 8));
    }
    kernel::utreexo::Hash hash;
    CSHA256().Write(bytes.data(), bytes.size()).Finalize(hash.data());
    return hash;
}

uint256 BlockHash(uint64_t value)
{
    uint256 hash;
    for (size_t i{0}; i < sizeof(value); ++i) {
        hash.begin()[i] = static_cast<unsigned char>(value >> (i * 8));
    }
    return hash;
}

kernel::utreexo::Hash ParseHash(const std::string& hex)
{
    const std::vector<unsigned char> bytes{ParseHex(hex)};
    BOOST_REQUIRE_EQUAL(bytes.size(), kernel::utreexo::Hash{}.size());
    kernel::utreexo::Hash hash;
    std::copy(bytes.begin(), bytes.end(), hash.begin());
    return hash;
}

std::vector<kernel::utreexo::Hash> ParseHashes(const UniValue& values)
{
    std::vector<kernel::utreexo::Hash> hashes;
    hashes.reserve(values.size());
    for (const UniValue& value : values.getValues()) hashes.push_back(ParseHash(value.get_str()));
    return hashes;
}

std::vector<uint64_t> ParseTargets(const UniValue& values)
{
    std::vector<uint64_t> targets;
    targets.reserve(values.size());
    for (const UniValue& value : values.getValues()) targets.push_back(value.getInt<uint64_t>());
    return targets;
}

} // namespace

BOOST_AUTO_TEST_SUITE(utreexo_forest_store_tests)

BOOST_FIXTURE_TEST_CASE(persist_prove_and_rewind, BasicTestingSetup)
{
    const fs::path path{m_path_root / "forest_store"};
    std::vector<kernel::utreexo::Hash> leaves;
    for (uint8_t value{0}; value < 16; ++value) leaves.push_back(LeafHash(value));
    const std::array<kernel::utreexo::Hash, 3> deletions{leaves[1], leaves[6], leaves[3]};
    const std::array<kernel::utreexo::Hash, 2> additions{LeafHash(100), LeafHash(101)};
    const uint256 first_hash{BlockHash(1)};
    const uint256 second_hash{BlockHash(2)};
    const uint256 replacement_hash{BlockHash(3)};

    kernel::utreexo::Stump first_state;
    kernel::utreexo::Stump second_state;
    {
        node::utreexo::ForestStore store{path, 1_MiB, /*memory=*/false, /*wipe=*/true};
        BOOST_REQUIRE(store.Load().has_value());
        BOOST_CHECK_EQUAL(store.GetHeight(), -1);

        const auto first_proof{store.Apply(first_hash, 0, {}, leaves)};
        BOOST_REQUIRE(first_proof.has_value());
        BOOST_CHECK(first_proof->targets.empty());
        first_state = store.GetStump();

        const auto second_proof{store.Apply(second_hash, 1, deletions, additions)};
        BOOST_REQUIRE(second_proof.has_value());
        BOOST_REQUIRE(first_state.Verify(deletions, *second_proof).has_value());
        const auto expected{first_state.Update(deletions, additions, *second_proof)};
        BOOST_REQUIRE(expected.has_value());
        BOOST_CHECK(store.GetStump() == *expected);
        second_state = store.GetStump();
        BOOST_CHECK(store.GetBlockHash() == second_hash);
        BOOST_CHECK_EQUAL(store.GetHeight(), 1);
        BOOST_CHECK_EQUAL(store.LeafCount(), leaves.size() - deletions.size() + additions.size());
        const uint64_t sync_batches{store.GetStats().sync_batches};
        BOOST_REQUIRE(store.Flush().has_value());
        BOOST_CHECK_EQUAL(store.GetStats().sync_batches, sync_batches + 1);
    }

    {
        node::utreexo::ForestStore store{path, 1_MiB};
        BOOST_REQUIRE(store.Load().has_value());
        BOOST_CHECK(store.GetBlockHash() == second_hash);
        BOOST_CHECK(store.GetStump() == second_state);

        const auto live_proof{store.Prove(std::array{leaves[2], additions[0]})};
        BOOST_REQUIRE(live_proof.has_value());
        const auto live_targets{store.GetLeafPositions(std::array{leaves[2], additions[0]})};
        BOOST_REQUIRE(live_targets.has_value());
        BOOST_CHECK(*live_targets == live_proof->targets);
        BOOST_REQUIRE(store.GetStump().Verify(std::array{leaves[2], additions[0]}, *live_proof).has_value());
        const auto missing_proof{
            store.Prove(std::array<kernel::utreexo::Hash, 1>{leaves[1]})};
        BOOST_REQUIRE(!missing_proof.has_value());
        BOOST_CHECK_EQUAL(static_cast<int>(missing_proof.error()),
                          static_cast<int>(node::utreexo::ForestError::MISSING_LEAF));
        const auto missing_target{
            store.GetLeafPositions(std::array<kernel::utreexo::Hash, 1>{leaves[1]})};
        BOOST_REQUIRE(!missing_target.has_value());
        BOOST_CHECK_EQUAL(static_cast<int>(missing_target.error()),
                          static_cast<int>(node::utreexo::ForestError::MISSING_LEAF));

        BOOST_REQUIRE(!store.Rewind(replacement_hash).has_value());
        BOOST_CHECK(store.GetStump() == second_state);
        BOOST_REQUIRE(store.Rewind(second_hash).has_value());
        BOOST_CHECK(store.GetBlockHash() == first_hash);
        BOOST_CHECK_EQUAL(store.GetHeight(), 0);
        BOOST_CHECK(store.GetStump() == first_state);

        const auto replacement{store.Apply(replacement_hash, 1, deletions, additions)};
        BOOST_REQUIRE(replacement.has_value());
        BOOST_CHECK(store.GetStump() == second_state);
    }

    node::utreexo::ForestStore restarted{path, 1_MiB};
    BOOST_REQUIRE(restarted.Load().has_value());
    BOOST_CHECK(restarted.GetBlockHash() == replacement_hash);
    BOOST_CHECK(restarted.GetStump() == second_state);
}

BOOST_FIXTURE_TEST_CASE(floresta_differential_reopen, BasicTestingSetup)
{
    const char* fixture_path{std::getenv("UTREEXO_DIFFERENTIAL_VECTORS")};
    if (fixture_path == nullptr) {
        BOOST_TEST_MESSAGE("UTREEXO_DIFFERENTIAL_VECTORS is unset; skipping generated Floresta vectors");
        BOOST_CHECK(true);
        return;
    }

    std::ifstream stream{fixture_path};
    BOOST_REQUIRE_MESSAGE(stream.is_open(), fixture_path);
    const std::string json{std::istreambuf_iterator<char>{stream}, std::istreambuf_iterator<char>{}};
    const UniValue tests{read_json(json)};
    BOOST_REQUIRE(!tests.empty());

    const fs::path path{m_path_root / "floresta_differential_store"};
    auto store{std::make_unique<node::utreexo::ForestStore>(
        path, 1_MiB, /*memory=*/false, /*wipe=*/true)};
    BOOST_REQUIRE(store->Load().has_value());

    int height{0};
    for (const UniValue& test : tests.getValues()) {
        BOOST_CHECK_EQUAL(store->GetStump().num_leaves,
                          test["parent_num_leaves"].getInt<uint64_t>());
        BOOST_CHECK(store->GetStump().roots == ParseHashes(test["parent_roots"]));

        const std::vector<kernel::utreexo::Hash> deletions{ParseHashes(test["deletions"])};
        const auto applied{store->Apply(
            BlockHash(static_cast<uint8_t>(height + 1)), height, deletions,
            ParseHashes(test["additions"]))};
        if (!applied) BOOST_FAIL(applied.error());
        BOOST_CHECK(applied->targets == ParseTargets(test["targets"]));
        BOOST_CHECK(applied->hashes == ParseHashes(test["proof_hashes"]));
        BOOST_CHECK_EQUAL(store->GetStump().num_leaves,
                          test["expected_num_leaves"].getInt<uint64_t>());
        BOOST_CHECK(store->GetStump().roots == ParseHashes(test["expected_roots"]));

        // Reconstruct all pointers and leaf lookups from persisted per-node
        // records before processing the next Floresta transition.
        store.reset();
        store = std::make_unique<node::utreexo::ForestStore>(path, 1_MiB);
        const auto loaded{store->Load()};
        if (!loaded) BOOST_FAIL(loaded.error());
        BOOST_CHECK_EQUAL(store->GetHeight(), height);
        BOOST_CHECK(store->GetBlockHash() == BlockHash(static_cast<uint8_t>(height + 1)));
        BOOST_CHECK(store->GetStump().roots == ParseHashes(test["expected_roots"]));
        ++height;
    }
}

BOOST_FIXTURE_TEST_CASE(floresta_differential_write_back, BasicTestingSetup)
{
    const char* fixture_path{std::getenv("UTREEXO_DIFFERENTIAL_VECTORS")};
    if (fixture_path == nullptr) {
        BOOST_TEST_MESSAGE("UTREEXO_DIFFERENTIAL_VECTORS is unset; skipping buffered Floresta vectors");
        BOOST_CHECK(true);
        return;
    }

    std::ifstream stream{fixture_path};
    BOOST_REQUIRE_MESSAGE(stream.is_open(), fixture_path);
    const std::string json{std::istreambuf_iterator<char>{stream}, std::istreambuf_iterator<char>{}};
    const UniValue tests{read_json(json)};
    BOOST_REQUIRE(!tests.empty());

    const fs::path path{m_path_root / "floresta_write_back_store"};
    constexpr size_t CACHE_BYTES{4_MiB};
    constexpr size_t WRITE_BACK_BYTES{512 * 1024};
    constexpr size_t LEAF_CACHE_BYTES{256 * 1024};
    kernel::utreexo::Stump expected;
    {
        node::utreexo::ForestStore store{
            path, CACHE_BYTES, /*memory=*/false, /*wipe=*/true,
            node::utreexo::ForestStore::DEFAULT_UNDO_RETENTION,
            WRITE_BACK_BYTES, LEAF_CACHE_BYTES};
        BOOST_REQUIRE(store.Load().has_value());
        int height{0};
        for (const UniValue& test : tests.getValues()) {
            const std::vector<kernel::utreexo::Hash> deletions{ParseHashes(test["deletions"])};
            const auto applied{store.Apply(
                BlockHash(static_cast<uint64_t>(height + 1)), height, deletions,
                ParseHashes(test["additions"]))};
            if (!applied) BOOST_FAIL(applied.error());
            BOOST_CHECK(applied->targets == ParseTargets(test["targets"]));
            BOOST_CHECK(applied->hashes == ParseHashes(test["proof_hashes"]));
            BOOST_CHECK_EQUAL(store.GetStump().num_leaves,
                              test["expected_num_leaves"].getInt<uint64_t>());
            BOOST_CHECK(store.GetStump().roots == ParseHashes(test["expected_roots"]));
            ++height;
        }
        expected = store.GetStump();
        BOOST_CHECK_GT(store.GetStats().overlay_node_hits, 0U);
        BOOST_REQUIRE(store.Flush().has_value());
        BOOST_CHECK_GT(store.GetStats().node_writes_coalesced, 0U);
    }

    node::utreexo::ForestStore reopened{
        path, CACHE_BYTES, /*memory=*/false, /*wipe=*/false,
        node::utreexo::ForestStore::DEFAULT_UNDO_RETENTION,
        WRITE_BACK_BYTES, LEAF_CACHE_BYTES};
    const auto loaded{reopened.Load()};
    if (!loaded) BOOST_FAIL(loaded.error());
    BOOST_CHECK(reopened.GetStump() == expected);
    BOOST_CHECK_EQUAL(reopened.GetHeight(), static_cast<int>(tests.size()) - 1);
}

BOOST_FIXTURE_TEST_CASE(bounded_undo_tracks_committed_marker, BasicTestingSetup)
{
    const fs::path path{m_path_root / "bounded_undo_store"};
    {
        node::utreexo::ForestStore store{
            path, 1_MiB, /*memory=*/false, /*wipe=*/true, /*undo_retention=*/3};
        BOOST_REQUIRE(store.Load().has_value());

        for (int height{0}; height < 6; ++height) {
            const std::vector<kernel::utreexo::Hash> addition{
                LeafHash(static_cast<uint8_t>(height + 1))};
            const auto applied{store.Apply(
                BlockHash(static_cast<uint8_t>(height + 1)), height, {}, addition)};
            if (!applied) BOOST_FAIL(applied.error());
        }
        BOOST_CHECK_EQUAL(store.UndoCount(), 6U);

        // Undo newer than the committed marker is never pruned. The three-block
        // committed recovery window starts at height 1, and heights 4 and 5 are
        // retained because the BaseIndex marker has not reached them yet.
        const auto first_prune{store.PruneUndo(BlockHash(4), /*committed_height=*/3)};
        if (!first_prune) BOOST_FAIL(first_prune.error());
        BOOST_CHECK_EQUAL(store.UndoCount(), 5U);

        const auto second_prune{store.PruneUndo(BlockHash(6), /*committed_height=*/5)};
        if (!second_prune) BOOST_FAIL(second_prune.error());
        BOOST_CHECK_EQUAL(store.UndoCount(), 3U);
    }

    node::utreexo::ForestStore restarted{
        path, 1_MiB, /*memory=*/false, /*wipe=*/false, /*undo_retention=*/3};
    BOOST_REQUIRE(restarted.Load().has_value());
    BOOST_CHECK_EQUAL(restarted.UndoCount(), 3U);
    for (int height{5}; height >= 3; --height) {
        const auto rewound{restarted.Rewind(BlockHash(static_cast<uint8_t>(height + 1)))};
        if (!rewound) BOOST_FAIL(rewound.error());
    }
    BOOST_CHECK_EQUAL(restarted.GetHeight(), 2);
    BOOST_CHECK_EQUAL(restarted.UndoCount(), 0U);
    // A still-durable marker may temporarily be above this working Forest
    // during a reorg. It is not an error and cannot authorize pruning.
    BOOST_REQUIRE(restarted.PruneUndo(BlockHash(6), /*committed_height=*/5).has_value());
    const std::vector<kernel::utreexo::Hash> replacement_addition{LeafHash(42)};
    BOOST_REQUIRE(restarted.Apply(BlockHash(42), 3, {}, replacement_addition).has_value());
    BOOST_REQUIRE(restarted.PruneUndo(
        BlockHash(4), /*committed_height=*/3).has_value());
    BOOST_CHECK_EQUAL(restarted.UndoCount(), 1U);
    BOOST_REQUIRE(restarted.Rewind(BlockHash(42)).has_value());
    BOOST_CHECK(!restarted.Rewind(BlockHash(3)).has_value());
}

BOOST_FIXTURE_TEST_CASE(bounded_cache_randomized_differential, BasicTestingSetup)
{
    const fs::path path{m_path_root / "bounded_cache_store"};
    // Half of this budget is assigned to the node cache, so only two
    // conservatively budgeted cache entries can be resident at once.
    constexpr size_t CACHE_BYTES{1024};
    node::utreexo::Forest oracle;
    std::vector<kernel::utreexo::Hash> live;
    uint64_t next_leaf{1};
    auto store{std::make_unique<node::utreexo::ForestStore>(
        path, CACHE_BYTES, /*memory=*/false, /*wipe=*/true)};
    BOOST_REQUIRE(store->Load().has_value());
    BOOST_REQUIRE_EQUAL(store->NodeCacheCapacity(), 2U);

    for (int height{0}; height < 300; ++height) {
        std::vector<kernel::utreexo::Hash> deletions;
        if (live.size() > 8) {
            std::set<size_t> indexes{
                static_cast<size_t>(height) % live.size(),
                (static_cast<size_t>(height) * 7 + 3) % live.size(),
                live.size() - 1,
            };
            for (const size_t index : indexes) deletions.push_back(live[index]);
        }
        std::vector<kernel::utreexo::Hash> additions;
        for (int i{0}; i < 1 + height % 5; ++i) additions.push_back(LeafHash64(next_leaf++));

        const auto expected_proof{oracle.Prove(deletions)};
        BOOST_REQUIRE(expected_proof.has_value());
        const auto applied{store->Apply(
            BlockHash(static_cast<uint64_t>(height + 1)), height, deletions, additions)};
        if (!applied) BOOST_FAIL(applied.error());
        BOOST_CHECK(*applied == *expected_proof);
        BOOST_REQUIRE(oracle.Modify(deletions, additions).has_value());
        BOOST_CHECK(store->GetStump() == oracle.GetStump());
        BOOST_CHECK_LE(store->CachedNodeCount(), store->NodeCacheCapacity());

        for (const auto& hash : deletions) {
            const auto found{std::ranges::find(live, hash)};
            BOOST_REQUIRE(found != live.end());
            live.erase(found);
        }
        live.insert(live.end(), additions.begin(), additions.end());
        BOOST_CHECK_EQUAL(store->LeafCount(), live.size());

        if (!live.empty() && height % 11 == 0) {
            std::vector<kernel::utreexo::Hash> requested{live.front()};
            if (live.size() > 1) requested.push_back(live.back());
            const auto disk_proof{store->Prove(requested)};
            const auto memory_proof{oracle.Prove(requested)};
            BOOST_REQUIRE(disk_proof.has_value());
            BOOST_REQUIRE(memory_proof.has_value());
            BOOST_CHECK(*disk_proof == *memory_proof);
        }

        if (height % 37 == 36) {
            const auto expected_stump{oracle.GetStump()};
            const uint64_t expected_nodes{store->NodeCount()};
            store.reset();
            store = std::make_unique<node::utreexo::ForestStore>(path, CACHE_BYTES);
            const auto loaded{store->Load()};
            if (!loaded) BOOST_FAIL(loaded.error());
            BOOST_CHECK(store->GetStump() == expected_stump);
            BOOST_CHECK_EQUAL(store->NodeCount(), expected_nodes);
            BOOST_CHECK_LE(store->CachedNodeCount(), store->NodeCacheCapacity());
        }
    }

    BOOST_CHECK_GT(store->NodeCount(), store->CachedNodeCount());
    BOOST_CHECK_LE(store->CachedNodeCount(), 2U);
    const node::utreexo::ForestStoreStats stats{store->GetStats()};
    BOOST_CHECK_GT(stats.apply_calls, 0U);
    BOOST_CHECK_EQUAL(stats.modify_calls, stats.apply_calls);
    BOOST_CHECK_GT(stats.proof_calls, stats.apply_calls);
    BOOST_CHECK_EQUAL(stats.proof_failures, 0U);
    BOOST_CHECK_GT(stats.cache_hits, 0U);
    BOOST_CHECK_GT(stats.cache_misses, 0U);
    BOOST_CHECK_GT(stats.cache_evictions, 0U);
    BOOST_CHECK_GT(stats.node_db_reads, 0U);
    BOOST_CHECK_GT(stats.leaf_db_reads, 0U);
    BOOST_CHECK_GT(stats.node_writes, 0U);
    BOOST_CHECK_GT(stats.leaf_writes, 0U);
    BOOST_CHECK_EQUAL(stats.write_batches, stats.apply_calls);
    BOOST_CHECK_GE(stats.proof_p95_us, stats.proof_p50_us);
    BOOST_CHECK_GE(stats.db_write_p95_us, stats.db_write_p50_us);
    BOOST_CHECK_GT(stats.disk_bytes, 0U);
    BOOST_CHECK_GT(stats.db_memory_bytes, 0U);
}

BOOST_FIXTURE_TEST_CASE(write_back_overlay_deterministic_replay, BasicTestingSetup)
{
    const fs::path path{m_path_root / "write_back_store"};
    constexpr size_t CACHE_BYTES{2_MiB};
    constexpr size_t WRITE_BACK_BYTES{512 * 1024};
    constexpr size_t LEAF_CACHE_BYTES{128 * 1024};
    node::utreexo::Forest oracle;
    std::vector<kernel::utreexo::Hash> live;
    uint64_t next_leaf{1};
    {
    node::utreexo::ForestStore store{
        path, CACHE_BYTES, /*memory=*/false, /*wipe=*/true,
        node::utreexo::ForestStore::DEFAULT_UNDO_RETENTION,
        WRITE_BACK_BYTES, LEAF_CACHE_BYTES};
    BOOST_REQUIRE(store.Load().has_value());
    const uint64_t initial_batches{store.GetStats().write_batches};

    for (int height{0}; height < 40; ++height) {
        std::vector<kernel::utreexo::Hash> deletions;
        if (live.size() > 12) {
            std::set<size_t> indexes{
                static_cast<size_t>(height * 5 + 1) % live.size(),
                static_cast<size_t>(height * 11 + 3) % live.size(),
            };
            for (const size_t index : indexes) deletions.push_back(live[index]);
        }
        std::vector<kernel::utreexo::Hash> additions;
        for (int i{0}; i < 2 + height % 4; ++i) additions.push_back(LeafHash64(next_leaf++));

        const auto expected_proof{oracle.Prove(deletions)};
        BOOST_REQUIRE(expected_proof.has_value());
        const auto applied{store.Apply(
            BlockHash(static_cast<uint64_t>(height + 1)), height, deletions, additions)};
        if (!applied) BOOST_FAIL(applied.error());
        BOOST_CHECK(*applied == *expected_proof);
        BOOST_REQUIRE(oracle.Modify(deletions, additions).has_value());
        BOOST_CHECK(store.GetStump() == oracle.GetStump());

        for (const auto& hash : deletions) {
            const auto found{std::ranges::find(live, hash)};
            BOOST_REQUIRE(found != live.end());
            live.erase(found);
        }
        live.insert(live.end(), additions.begin(), additions.end());

        if (!live.empty() && height % 7 == 0) {
            const std::array<kernel::utreexo::Hash, 1> requested{live[height % live.size()]};
            const auto proof{store.Prove(requested)};
            BOOST_REQUIRE(proof.has_value());
            BOOST_REQUIRE(store.GetStump().Verify(requested, *proof).has_value());
        }
    }

    const auto dirty_stats{store.GetStats()};
    BOOST_CHECK_EQUAL(dirty_stats.write_batches, initial_batches);
    BOOST_CHECK_EQUAL(dirty_stats.logical_height, 39);
    BOOST_CHECK_EQUAL(dirty_stats.flushed_height, -1);
    BOOST_CHECK_EQUAL(dirty_stats.durable_height, -1);
    BOOST_CHECK_GT(dirty_stats.overlay_bytes, 0U);
    BOOST_CHECK_GT(dirty_stats.overlay_nodes, 0U);
    BOOST_CHECK_EQUAL(dirty_stats.overlay_undos, 40U);
    BOOST_CHECK_GT(dirty_stats.overlay_node_hits, 0U);
    BOOST_CHECK_GT(dirty_stats.overlay_leaf_hits, 0U);

    BOOST_REQUIRE(store.Flush().has_value());
    const auto flushed_stats{store.GetStats()};
    BOOST_CHECK_EQUAL(flushed_stats.write_batches, initial_batches + 1);
    BOOST_CHECK_EQUAL(flushed_stats.logical_height, 39);
    BOOST_CHECK_EQUAL(flushed_stats.flushed_height, 39);
    BOOST_CHECK_EQUAL(flushed_stats.durable_height, 39);
    BOOST_CHECK_EQUAL(flushed_stats.overlay_bytes, 0U);
    BOOST_CHECK_EQUAL(flushed_stats.overlay_flushes, 1U);
    BOOST_CHECK_EQUAL(flushed_stats.overlay_blocks_flushed, 40U);
    BOOST_CHECK_GT(flushed_stats.node_writes_coalesced, 0U);
    BOOST_CHECK_GT(flushed_stats.leaf_writes_coalesced, 0U);
    BOOST_CHECK_LT(flushed_stats.node_writes, flushed_stats.node_write_requests);
    BOOST_CHECK_LT(flushed_stats.leaf_writes, flushed_stats.leaf_write_requests);
    }

    node::utreexo::ForestStore restarted{
        path, CACHE_BYTES, /*memory=*/false, /*wipe=*/false,
        node::utreexo::ForestStore::DEFAULT_UNDO_RETENTION,
        WRITE_BACK_BYTES, LEAF_CACHE_BYTES};
    const auto loaded{restarted.Load()};
    if (!loaded) BOOST_FAIL(loaded.error());
    BOOST_CHECK(restarted.GetStump() == oracle.GetStump());
    BOOST_CHECK_EQUAL(restarted.GetHeight(), 39);
}

BOOST_FIXTURE_TEST_CASE(write_back_reorg_flush_and_crash_recovery, BasicTestingSetup)
{
    const fs::path path{m_path_root / "write_back_recovery_store"};
    constexpr size_t CACHE_BYTES{2_MiB};
    constexpr size_t WRITE_BACK_BYTES{512 * 1024};
    constexpr size_t LEAF_CACHE_BYTES{64 * 1024};
    const std::vector<kernel::utreexo::Hash> initial{
        LeafHash64(1), LeafHash64(2), LeafHash64(3), LeafHash64(4),
        LeafHash64(5), LeafHash64(6), LeafHash64(7), LeafHash64(8)};
    const std::array<kernel::utreexo::Hash, 1> delete_one{initial[2]};
    const std::array<kernel::utreexo::Hash, 1> add_one{LeafHash64(100)};
    const std::array<kernel::utreexo::Hash, 1> delete_two{initial[5]};
    const std::array<kernel::utreexo::Hash, 1> add_two{LeafHash64(101)};
    kernel::utreexo::Stump durable_stump;

    {
        node::utreexo::ForestStore store{
            path, CACHE_BYTES, /*memory=*/false, /*wipe=*/true,
            node::utreexo::ForestStore::DEFAULT_UNDO_RETENTION,
            WRITE_BACK_BYTES, LEAF_CACHE_BYTES};
        BOOST_REQUIRE(store.Load().has_value());
        BOOST_REQUIRE(store.Apply(BlockHash(1), 0, {}, initial).has_value());
        BOOST_REQUIRE(store.Flush().has_value());
        durable_stump = store.GetStump();

        BOOST_REQUIRE(store.Apply(BlockHash(2), 1, delete_one, add_one).has_value());
        const kernel::utreexo::Stump first_dirty{store.GetStump()};
        BOOST_REQUIRE(store.Apply(BlockHash(3), 2, delete_two, add_two).has_value());
        BOOST_CHECK_EQUAL(store.GetStats().durable_height, 0);

        BOOST_REQUIRE(store.Rewind(BlockHash(3)).has_value());
        BOOST_CHECK(store.GetStump() == first_dirty);
        BOOST_REQUIRE(store.Rewind(BlockHash(2)).has_value());
        BOOST_CHECK(store.GetStump() == durable_stump);
        BOOST_CHECK_EQUAL(store.GetHeight(), 0);
        BOOST_REQUIRE(store.Flush().has_value());

        // Exercise the same two-block rewind after the dirty window has first
        // crossed a durable boundary and its undo records come from LevelDB.
        BOOST_REQUIRE(store.Apply(BlockHash(2), 1, delete_one, add_one).has_value());
        BOOST_REQUIRE(store.Apply(BlockHash(3), 2, delete_two, add_two).has_value());
        BOOST_REQUIRE(store.Flush().has_value());
        BOOST_REQUIRE(store.Rewind(BlockHash(3)).has_value());
        BOOST_REQUIRE(store.Rewind(BlockHash(2)).has_value());
        BOOST_CHECK(store.GetStump() == durable_stump);
        BOOST_REQUIRE(store.Flush().has_value());

        // An unflushed logical tip is intentionally disposable. BaseIndex's
        // durable locator remains at the old tip and will replay this bounded
        // gap after an actual process crash.
        BOOST_REQUIRE(store.Apply(BlockHash(2), 1, delete_one, add_one).has_value());
        BOOST_REQUIRE(store.Apply(BlockHash(3), 2, delete_two, add_two).has_value());
        BOOST_CHECK_EQUAL(store.GetHeight(), 2);
        BOOST_CHECK_EQUAL(store.GetStats().durable_height, 0);
    }

    node::utreexo::ForestStore recovered{
        path, CACHE_BYTES, /*memory=*/false, /*wipe=*/false,
        node::utreexo::ForestStore::DEFAULT_UNDO_RETENTION,
        WRITE_BACK_BYTES, LEAF_CACHE_BYTES};
    const auto loaded{recovered.Load()};
    if (!loaded) BOOST_FAIL(loaded.error());
    BOOST_CHECK_EQUAL(recovered.GetHeight(), 0);
    BOOST_CHECK(recovered.GetStump() == durable_stump);
}

BOOST_FIXTURE_TEST_CASE(write_back_budget_and_leaf_cache_are_bounded, BasicTestingSetup)
{
    const fs::path path{m_path_root / "write_back_budget_store"};
    constexpr size_t CACHE_BYTES{64 * 1024};
    constexpr size_t WRITE_BACK_BYTES{4 * 1024};
    // The conservative accounting deliberately gives this cache two entries.
    constexpr size_t LEAF_CACHE_BYTES{384};
    node::utreexo::ForestStore store{
        path, CACHE_BYTES, /*memory=*/false, /*wipe=*/true,
        node::utreexo::ForestStore::DEFAULT_UNDO_RETENTION,
        WRITE_BACK_BYTES, LEAF_CACHE_BYTES};
    BOOST_REQUIRE(store.Load().has_value());
    BOOST_CHECK_EQUAL(store.LeafCacheCapacity(), 2U);

    std::vector<kernel::utreexo::Hash> leaves;
    for (uint64_t value{1}; value <= 32; ++value) leaves.push_back(LeafHash64(value));
    BOOST_REQUIRE(store.Apply(BlockHash(1), 0, {}, leaves).has_value());
    auto stats{store.GetStats()};
    BOOST_CHECK_GT(stats.overlay_budget_flushes, 0U);
    BOOST_CHECK_EQUAL(stats.flushed_height, 0);
    BOOST_CHECK_EQUAL(stats.durable_height, -1);
    BOOST_CHECK_LE(stats.overlay_bytes, WRITE_BACK_BYTES);
    BOOST_CHECK_LE(store.CachedLeafCount(), store.LeafCacheCapacity());

    const uint64_t misses_before{stats.leaf_cache_misses};
    const std::array<kernel::utreexo::Hash, 1> requested{leaves.front()};
    BOOST_REQUIRE(store.GetLeafPositions(requested).has_value());
    BOOST_REQUIRE(store.GetLeafPositions(requested).has_value());
    const std::array<kernel::utreexo::Hash, 1> missing{LeafHash64(1'000)};
    BOOST_REQUIRE(!store.GetLeafPositions(missing).has_value());
    BOOST_REQUIRE(!store.GetLeafPositions(missing).has_value());
    stats = store.GetStats();
    BOOST_CHECK_GE(stats.leaf_cache_misses, misses_before + 2);
    BOOST_CHECK_GE(stats.leaf_cache_hits, 2U);
    BOOST_CHECK_GT(stats.leaf_cache_evictions, 0U);
    BOOST_CHECK_LE(store.CachedLeafCount(), 2U);

    BOOST_REQUIRE(store.Flush().has_value());
    BOOST_CHECK_EQUAL(store.GetStats().durable_height, 0);
}

BOOST_FIXTURE_TEST_CASE(record_mode_restart_hash_all_and_rewind, BasicTestingSetup)
{
    const fs::path normal_path{m_path_root / "normal_forest_store"};
    const fs::path record_path{m_path_root / "record_forest_store"};
    node::utreexo::ForestStore normal{
        normal_path, 1_MiB, /*memory=*/false, /*wipe=*/true};
    auto recorded{std::make_unique<node::utreexo::ForestStore>(
        record_path, 1_MiB, /*memory=*/false, /*wipe=*/true)};
    BOOST_REQUIRE(normal.Load().has_value());
    BOOST_REQUIRE(recorded->Load().has_value());
    BOOST_REQUIRE(recorded->StartRecording().has_value());
    BOOST_CHECK(recorded->IsRecording());
    BOOST_CHECK(!normal.Record(BlockHash(1), 0, {}, {}).has_value());

    std::vector<kernel::utreexo::Hash> live;
    uint64_t next_leaf{1};
    constexpr int CHECKPOINT_HEIGHT{119};
    for (int height{0}; height <= CHECKPOINT_HEIGHT; ++height) {
        std::vector<kernel::utreexo::Hash> deletions;
        if (live.size() > 12) {
            std::set<size_t> indexes{
                static_cast<size_t>(height * 11 + 1) % live.size(),
                static_cast<size_t>(height * 17 + 5) % live.size(),
                live.size() - 1,
            };
            for (const size_t index : indexes) deletions.push_back(live[index]);
        }
        std::vector<kernel::utreexo::Hash> additions;
        for (int i{0}; i < 2 + height % 7; ++i) additions.push_back(LeafHash64(next_leaf++));

        const uint256 block_hash{BlockHash(static_cast<uint64_t>(height + 1))};
        const auto normal_applied{normal.Apply(block_hash, height, deletions, additions)};
        if (!normal_applied) BOOST_FAIL(normal_applied.error());
        const auto record_applied{recorded->Record(block_hash, height, deletions, additions)};
        if (!record_applied) BOOST_FAIL(record_applied.error());
        BOOST_CHECK_EQUAL(recorded->GetNumLeaves(), normal.GetStump().num_leaves);
        BOOST_CHECK(recorded->IsRecording());

        for (const auto& hash : deletions) {
            const auto found{std::ranges::find(live, hash)};
            BOOST_REQUIRE(found != live.end());
            live.erase(found);
        }
        live.insert(live.end(), additions.begin(), additions.end());

        if (height % 23 == 22) {
            recorded.reset();
            recorded = std::make_unique<node::utreexo::ForestStore>(record_path, 1_MiB);
            const auto loaded{recorded->Load()};
            if (!loaded) BOOST_FAIL(loaded.error());
            BOOST_CHECK(recorded->IsRecording());
            BOOST_CHECK_EQUAL(recorded->GetHeight(), height);
            BOOST_CHECK_EQUAL(recorded->GetNumLeaves(), normal.GetStump().num_leaves);
        }
    }

    BOOST_REQUIRE(!live.empty());
    const std::array<kernel::utreexo::Hash, 1> requested{live.front()};
    const auto unavailable{recorded->Prove(requested)};
    BOOST_REQUIRE(!unavailable.has_value());
    BOOST_CHECK_EQUAL(static_cast<int>(unavailable.error()),
                      static_cast<int>(node::utreexo::ForestError::RECORDING));

    const auto finished{recorded->FinishRecording()};
    if (!finished) BOOST_FAIL(finished.error());
    BOOST_CHECK(!recorded->IsRecording());
    BOOST_CHECK(recorded->GetStump() == normal.GetStump());
    const auto proof{recorded->Prove(requested)};
    BOOST_REQUIRE(proof.has_value());
    BOOST_REQUIRE(recorded->GetStump().Verify(requested, *proof).has_value());

    // A normal block after HashAll proves the Forest fully transitioned out
    // of record mode. Rewinding it stays normal; rewinding the checkpoint
    // restores the persisted record-mode boundary and can be hashed again.
    const std::vector<kernel::utreexo::Hash> additions{LeafHash64(next_leaf++)};
    const uint256 continuation_hash{BlockHash(CHECKPOINT_HEIGHT + 2)};
    BOOST_REQUIRE(normal.Apply(
        continuation_hash, CHECKPOINT_HEIGHT + 1, {}, additions).has_value());
    BOOST_REQUIRE(recorded->Apply(
        continuation_hash, CHECKPOINT_HEIGHT + 1, {}, additions).has_value());
    BOOST_CHECK(recorded->GetStump() == normal.GetStump());
    BOOST_REQUIRE(normal.Rewind(continuation_hash).has_value());
    BOOST_REQUIRE(recorded->Rewind(continuation_hash).has_value());
    BOOST_CHECK(!recorded->IsRecording());

    const uint256 checkpoint_hash{BlockHash(CHECKPOINT_HEIGHT + 1)};
    BOOST_REQUIRE(normal.Rewind(checkpoint_hash).has_value());
    BOOST_REQUIRE(recorded->Rewind(checkpoint_hash).has_value());
    BOOST_CHECK(recorded->IsRecording());
    BOOST_CHECK_EQUAL(recorded->GetHeight(), CHECKPOINT_HEIGHT - 1);
    BOOST_REQUIRE(recorded->FinishRecording().has_value());
    BOOST_CHECK(recorded->GetStump() == normal.GetStump());

    recorded.reset();
    node::utreexo::ForestStore reopened{record_path, 1_MiB};
    BOOST_REQUIRE(reopened.Load().has_value());
    BOOST_CHECK(!reopened.IsRecording());
    BOOST_CHECK(reopened.GetStump() == normal.GetStump());
}

BOOST_FIXTURE_TEST_CASE(record_mode_resumes_existing_hashed_forest, BasicTestingSetup)
{
    const fs::path normal_path{m_path_root / "normal_resume_store"};
    const fs::path record_path{m_path_root / "record_resume_store"};
    node::utreexo::ForestStore normal{
        normal_path, 1_MiB, /*memory=*/false, /*wipe=*/true};
    auto recorded{std::make_unique<node::utreexo::ForestStore>(
        record_path, 1_MiB, /*memory=*/false, /*wipe=*/true)};
    BOOST_REQUIRE(normal.Load().has_value());
    BOOST_REQUIRE(recorded->Load().has_value());

    std::vector<kernel::utreexo::Hash> live;
    uint64_t next_leaf{1};
    uint64_t normal_writes_after_restart{0};
    constexpr int RECORD_FROM_HEIGHT{40};
    constexpr int FINAL_HEIGHT{119};
    for (int height{0}; height <= FINAL_HEIGHT; ++height) {
        std::vector<kernel::utreexo::Hash> deletions;
        if (live.size() > 12) {
            std::set<size_t> indexes{
                static_cast<size_t>(height * 13 + 2) % live.size(),
                static_cast<size_t>(height * 19 + 7) % live.size(),
                live.size() - 1,
            };
            for (const size_t index : indexes) deletions.push_back(live[index]);
        }
        std::vector<kernel::utreexo::Hash> additions;
        for (int i{0}; i < 3 + height % 6; ++i) additions.push_back(LeafHash64(next_leaf++));

        if (height == RECORD_FROM_HEIGHT) {
            const kernel::utreexo::Stump boundary{recorded->GetStump()};
            BOOST_REQUIRE(recorded->StartRecording().has_value());
            BOOST_CHECK(recorded->IsRecording());
            // Simulate a crash after the synchronous mode marker but before
            // the first deferred-hash block update.
            recorded.reset();
            recorded = std::make_unique<node::utreexo::ForestStore>(record_path, 1_MiB);
            BOOST_REQUIRE(recorded->Load().has_value());
            BOOST_CHECK(recorded->IsRecording());
            BOOST_CHECK(recorded->GetStump() == boundary);
        }

        const uint256 block_hash{BlockHash(static_cast<uint64_t>(height + 1))};
        BOOST_REQUIRE(normal.Apply(block_hash, height, deletions, additions).has_value());
        if (height < RECORD_FROM_HEIGHT) {
            BOOST_REQUIRE(recorded->Apply(block_hash, height, deletions, additions).has_value());
            BOOST_CHECK(recorded->GetStump() == normal.GetStump());
        } else {
            BOOST_REQUIRE(recorded->Record(block_hash, height, deletions, additions).has_value());
            BOOST_CHECK(recorded->IsRecording());
        }

        for (const auto& hash : deletions) {
            const auto found{std::ranges::find(live, hash)};
            BOOST_REQUIRE(found != live.end());
            live.erase(found);
        }
        live.insert(live.end(), additions.begin(), additions.end());

        if (height == 79) {
            recorded.reset();
            recorded = std::make_unique<node::utreexo::ForestStore>(record_path, 1_MiB);
            BOOST_REQUIRE(recorded->Load().has_value());
            BOOST_CHECK(recorded->IsRecording());
            BOOST_CHECK_EQUAL(recorded->GetHeight(), height);
            normal_writes_after_restart = normal.GetStats().node_writes;
        }
    }

    BOOST_CHECK_LT(recorded->GetStats().node_writes,
                   normal.GetStats().node_writes - normal_writes_after_restart);
    BOOST_REQUIRE(recorded->FinishRecording().has_value());
    BOOST_CHECK(!recorded->IsRecording());
    BOOST_CHECK(recorded->GetStump() == normal.GetStump());
    BOOST_REQUIRE(!live.empty());
    const std::array<kernel::utreexo::Hash, 2> requested{live.front(), live.back()};
    const auto proof{recorded->Prove(requested)};
    BOOST_REQUIRE(proof.has_value());
    BOOST_REQUIRE(recorded->GetStump().Verify(requested, *proof).has_value());
}

BOOST_FIXTURE_TEST_CASE(record_mode_avoids_repeated_ancestor_writes, BasicTestingSetup)
{
    node::utreexo::ForestStore normal{
        m_path_root / "normal_write_store", 1_MiB, /*memory=*/false, /*wipe=*/true};
    node::utreexo::ForestStore recorded{
        m_path_root / "record_write_store", 1_MiB, /*memory=*/false, /*wipe=*/true};
    BOOST_REQUIRE(normal.Load().has_value());
    BOOST_REQUIRE(recorded.Load().has_value());
    BOOST_REQUIRE(recorded.StartRecording().has_value());

    std::vector<kernel::utreexo::Hash> leaves;
    leaves.reserve(2'048);
    for (uint64_t i{1}; i <= 2'048; ++i) leaves.push_back(LeafHash64(i));
    BOOST_REQUIRE(normal.Apply(BlockHash(1), 0, {}, leaves).has_value());
    BOOST_REQUIRE(recorded.Record(BlockHash(1), 0, {}, leaves).has_value());

    std::vector<kernel::utreexo::Hash> deletions;
    for (size_t i{3}; i < leaves.size() && deletions.size() < 128; i += 13) {
        deletions.push_back(leaves[i]);
    }
    const uint64_t normal_before{normal.GetStats().node_writes};
    const uint64_t record_before{recorded.GetStats().node_writes};
    BOOST_REQUIRE(normal.Apply(BlockHash(2), 1, deletions, {}).has_value());
    BOOST_REQUIRE(recorded.Record(BlockHash(2), 1, deletions, {}).has_value());
    const uint64_t normal_writes{normal.GetStats().node_writes - normal_before};
    const uint64_t record_writes{recorded.GetStats().node_writes - record_before};
    BOOST_CHECK_LT(record_writes, normal_writes);

    const auto finished{recorded.FinishRecording()};
    if (!finished) BOOST_FAIL(finished.error());
    BOOST_CHECK(recorded.GetStump() == normal.GetStump());
}

BOOST_FIXTURE_TEST_CASE(corruption_fails_closed, BasicTestingSetup)
{
    const fs::path root_path{m_path_root / "corrupt_root_store"};
    const std::vector<kernel::utreexo::Hash> leaves{
        LeafHash64(1), LeafHash64(2), LeafHash64(3), LeafHash64(4)};
    {
        node::utreexo::ForestStore store{
            root_path, 1_MiB, /*memory=*/false, /*wipe=*/true};
        BOOST_REQUIRE(store.Load().has_value());
        BOOST_REQUIRE(store.Apply(BlockHash(1), 0, {}, leaves).has_value());
    }
    {
        CDBWrapper db{DBParams{
            .path = root_path,
            .cache_bytes = 1_MiB,
            .memory_only = false,
            .wipe_data = false,
            .obfuscate = false,
        }};
        StoredMetadata metadata;
        BOOST_REQUIRE(db.Read(TEST_DB_METADATA, metadata));
        BOOST_REQUIRE(!metadata.roots.empty());
        db.Erase(std::pair{TEST_DB_NODE, metadata.roots.front()}, /*fSync=*/true);
    }
    node::utreexo::ForestStore corrupt_root{root_path, 1_MiB};
    BOOST_CHECK(!corrupt_root.Load().has_value());

    const fs::path leaf_path{m_path_root / "corrupt_leaf_store"};
    {
        node::utreexo::ForestStore store{
            leaf_path, 1_MiB, /*memory=*/false, /*wipe=*/true};
        BOOST_REQUIRE(store.Load().has_value());
        BOOST_REQUIRE(store.Apply(BlockHash(1), 0, {}, leaves).has_value());
    }
    {
        CDBWrapper db{DBParams{
            .path = leaf_path,
            .cache_bytes = 1_MiB,
            .memory_only = false,
            .wipe_data = false,
            .obfuscate = false,
        }};
        uint64_t leaf_id{0};
        BOOST_REQUIRE(db.Read(std::pair{TEST_DB_LEAF, leaves.front()}, leaf_id));
        db.Erase(std::pair{TEST_DB_NODE, leaf_id}, /*fSync=*/true);
    }
    node::utreexo::ForestStore corrupt_leaf{leaf_path, 1_MiB};
    BOOST_REQUIRE(corrupt_leaf.Load().has_value());
    const auto proof{corrupt_leaf.Prove(std::span{leaves}.first(1))};
    BOOST_REQUIRE(!proof.has_value());
    BOOST_CHECK_EQUAL(static_cast<int>(proof.error()),
                      static_cast<int>(node::utreexo::ForestError::MISSING_NODE));
    const node::utreexo::ForestStoreStats stats{corrupt_leaf.GetStats()};
    BOOST_CHECK_EQUAL(stats.proof_calls, 1U);
    BOOST_CHECK_EQUAL(stats.proof_failures, 1U);
}

BOOST_AUTO_TEST_SUITE_END()
