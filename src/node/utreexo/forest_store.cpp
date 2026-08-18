// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit-license.php.

#include <node/utreexo/forest_store.h>

#include <dbwrapper.h>
#include <kernel/utreexo/hash.h>
#include <kernel/utreexo/proof.h>
#include <kernel/utreexo/stump.h>
#include <serialize.h>
#include <uint256.h>
#include <util/byte_units.h>
#include <util/expected.h>
#include <util/log.h>
#include <util/time.h>

#include <algorithm>
#include <array>
#include <bit>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <functional>
#include <list>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <sstream>
#include <span>
#include <stdexcept>
#include <string>
#include <system_error>
#include <unordered_map>
#include <utility>
#include <vector>

namespace node::utreexo {
namespace {

constexpr uint8_t DB_FORMAT{'V'};
constexpr uint8_t DB_METADATA{'M'};
constexpr uint8_t DB_NODE{'N'};
constexpr uint8_t DB_LEAF{'L'};
constexpr uint8_t DB_UNDO{'U'};
constexpr uint8_t DB_RECORDING{'R'};
constexpr uint8_t DB_UNDO_RECORDING{'S'};
constexpr uint32_t FOREST_STORE_FORMAT{3};
constexpr uint8_t MAX_FOREST_ROWS{63};
// Includes the unordered-map/list bookkeeping and allocator overhead, not
// only the serialized 57-byte NodeRecord.
constexpr size_t NODE_CACHE_ENTRY_BYTES{256};
constexpr auto WRITE_STALL_THRESHOLD{100ms};
constexpr std::array<uint64_t, 15> PROOF_LATENCY_BUCKETS_US{
    10, 50, 100, 250, 500, 1'000, 2'500, 5'000,
    10'000, 25'000, 50'000, 100'000, 250'000, 500'000, 1'000'000};

uint64_t ElapsedMicros(SteadyClock::time_point start)
{
    return static_cast<uint64_t>(std::max<int64_t>(
        0, Ticks<std::chrono::microseconds>(SteadyClock::now() - start)));
}

struct NodeRecord {
    uint64_t parent{0};
    uint64_t left{0};
    uint64_t right{0};
    kernel::utreexo::Hash hash;
    bool leaf{false};

    SERIALIZE_METHODS(NodeRecord, obj)
    {
        READWRITE(obj.parent, obj.left, obj.right, obj.hash, obj.leaf);
    }
};

struct MetadataRecord {
    uint256 block_hash;
    int height{-1};
    uint64_t num_leaves{0};
    uint64_t live_leaves{0};
    uint64_t node_count{0};
    uint64_t next_node_id{1};
    std::vector<uint64_t> roots;
    std::vector<kernel::utreexo::Hash> root_hashes;
    std::vector<uint256> undo_hashes;

    SERIALIZE_METHODS(MetadataRecord, obj)
    {
        READWRITE(obj.block_hash, obj.height, obj.num_leaves, obj.live_leaves,
                  obj.node_count, obj.next_node_id, obj.roots, obj.root_hashes,
                  obj.undo_hashes);
    }
};

struct NodeUndo {
    uint64_t id{0};
    bool existed{false};
    NodeRecord record;

    SERIALIZE_METHODS(NodeUndo, obj)
    {
        READWRITE(obj.id, obj.existed);
        if (obj.existed) READWRITE(obj.record);
    }
};

struct LeafUndo {
    kernel::utreexo::Hash hash;
    bool existed{false};
    uint64_t id{0};

    SERIALIZE_METHODS(LeafUndo, obj)
    {
        READWRITE(obj.hash, obj.existed);
        if (obj.existed) READWRITE(obj.id);
    }
};

struct UndoRecord {
    MetadataRecord previous;
    std::vector<NodeUndo> nodes;
    std::vector<LeafUndo> leaves;

    SERIALIZE_METHODS(UndoRecord, obj) { READWRITE(obj.previous, obj.nodes, obj.leaves); }
};

auto NodeKey(uint64_t id) { return std::pair{DB_NODE, id}; }
auto LeafKey(const kernel::utreexo::Hash& hash) { return std::pair{DB_LEAF, hash}; }
auto UndoKey(const uint256& hash) { return std::pair{DB_UNDO, hash}; }
auto UndoRecordingKey(const uint256& hash) { return std::pair{DB_UNDO_RECORDING, hash}; }

bool IsEmpty(const kernel::utreexo::Hash& hash)
{
    return std::ranges::all_of(hash, [](unsigned char byte) { return byte == 0; });
}

uint8_t TreeRows(uint64_t num_leaves)
{
    return num_leaves == 0 ? 0 : std::bit_width(num_leaves - 1);
}

uint64_t PositionMask(uint8_t forest_rows)
{
    const unsigned __int128 width{static_cast<unsigned __int128>(2) << forest_rows};
    return static_cast<uint64_t>(width - 1);
}

uint8_t DetectRow(uint64_t position, uint8_t forest_rows)
{
    uint8_t row{0};
    uint64_t marker{uint64_t{1} << forest_rows};
    while ((position & marker) != 0) {
        ++row;
        marker >>= 1;
    }
    return row;
}

uint64_t StartPositionAtRow(uint8_t row, uint8_t forest_rows)
{
    const unsigned __int128 width{static_cast<unsigned __int128>(2) << forest_rows};
    return static_cast<uint64_t>(width -
        (static_cast<unsigned __int128>(2) << (forest_rows - row)));
}

uint64_t Translate(uint64_t position, uint8_t from_rows, uint8_t to_rows)
{
    const uint8_t row{DetectRow(position, from_rows)};
    if (row == 0) return position;
    return position - StartPositionAtRow(row, from_rows) + StartPositionAtRow(row, to_rows);
}

uint64_t Parent(uint64_t position, uint8_t forest_rows)
{
    return (position >> 1) | (uint64_t{1} << forest_rows);
}

uint64_t LeftChild(uint64_t position, uint8_t forest_rows)
{
    return (position << 1) & PositionMask(forest_rows);
}

uint64_t RootPosition(uint64_t num_leaves, uint8_t row, uint8_t forest_rows)
{
    const unsigned __int128 mask{PositionMask(forest_rows)};
    const unsigned __int128 before{
        static_cast<unsigned __int128>(num_leaves) & (mask << (row + 1))};
    const unsigned __int128 shifted{
        (before >> row) | (mask << (forest_rows + 1 - row))};
    return static_cast<uint64_t>(shifted & mask);
}

bool IsRootPosition(uint64_t position, uint64_t num_leaves, uint8_t forest_rows)
{
    const uint8_t row{DetectRow(position, forest_rows)};
    return ((num_leaves >> row) & 1) != 0 &&
        RootPosition(num_leaves, row, forest_rows) == position;
}

std::vector<uint64_t> ProofPositions(
    std::vector<uint64_t> targets, uint64_t num_leaves, uint8_t forest_rows)
{
    std::sort(targets.begin(), targets.end());
    std::vector<uint64_t> proof_positions;
    proof_positions.reserve(targets.size() * (forest_rows + 1));

    for (uint8_t row{0}; row <= forest_rows; ++row) {
        for (size_t i{0}; i < targets.size(); ++i) {
            const uint64_t target{targets[i]};
            if (DetectRow(target, forest_rows) != row ||
                IsRootPosition(target, num_leaves, forest_rows)) {
                continue;
            }
            if (i + 1 < targets.size() && (target | 1) == targets[i + 1]) {
                targets[i] = Parent(target, forest_rows);
                ++i;
                continue;
            }
            proof_positions.push_back(target ^ 1);
            targets[i] = Parent(target, forest_rows);
        }
        std::sort(targets.begin(), targets.end());
    }
    return proof_positions;
}

template <typename ReadNode>
std::optional<uint64_t> GetPosition(
    uint64_t node_id, const MetadataRecord& metadata, ReadNode&& read_node)
{
    std::vector<bool> right_path;
    uint64_t current_id{node_id};
    for (uint8_t depth{0}; depth <= MAX_FOREST_ROWS; ++depth) {
        const auto current{read_node(current_id)};
        if (!current) return std::nullopt;
        if (current->parent == 0) break;
        const auto parent{read_node(current->parent)};
        if (!parent) return std::nullopt;
        if (parent->left == current_id) {
            right_path.push_back(false);
        } else if (parent->right == current_id) {
            right_path.push_back(true);
        } else {
            return std::nullopt;
        }
        current_id = current->parent;
        if (depth == MAX_FOREST_ROWS) return std::nullopt;
    }

    const uint8_t forest_rows{TreeRows(metadata.num_leaves)};
    size_t root_index{0};
    for (int row{forest_rows}; row >= 0; --row) {
        if (((metadata.num_leaves >> row) & 1) == 0) continue;
        if (root_index >= metadata.roots.size()) return std::nullopt;
        if (metadata.roots[root_index] == current_id) {
            uint64_t position{RootPosition(metadata.num_leaves, row, forest_rows)};
            for (auto it{right_path.rbegin()}; it != right_path.rend(); ++it) {
                position = LeftChild(position, forest_rows) + (*it ? 1 : 0);
            }
            return position;
        }
        ++root_index;
    }
    return std::nullopt;
}

template <typename ReadNode>
std::optional<NodeRecord> GetNodeAtPosition(
    uint64_t position, const MetadataRecord& metadata, ReadNode&& read_node)
{
    const uint8_t forest_rows{TreeRows(metadata.num_leaves)};
    const uint8_t target_row{DetectRow(position, forest_rows)};
    size_t root_index{0};

    for (int row{forest_rows}; row >= 0; --row) {
        if (((metadata.num_leaves >> row) & 1) == 0) continue;
        if (root_index >= metadata.roots.size()) return std::nullopt;
        uint64_t node_id{metadata.roots[root_index++]};
        if (target_row > row) continue;

        uint64_t ancestor{position};
        std::vector<bool> right_path;
        for (uint8_t current_row{target_row}; current_row < row; ++current_row) {
            right_path.push_back((ancestor & 1) != 0);
            ancestor = Parent(ancestor, forest_rows);
        }
        if (ancestor != RootPosition(metadata.num_leaves, row, forest_rows)) continue;

        auto node{read_node(node_id)};
        if (!node) return std::nullopt;
        for (auto it{right_path.rbegin()}; it != right_path.rend(); ++it) {
            node_id = *it ? node->right : node->left;
            if (node_id == 0) return std::nullopt;
            node = read_node(node_id);
            if (!node) return std::nullopt;
        }
        return node;
    }
    return std::nullopt;
}

template <typename ReadNode, typename ReadLeaf>
util::Expected<std::vector<uint64_t>, ForestError> LeafPositionsFromDisk(
    std::span<const kernel::utreexo::Hash> leaves,
    const MetadataRecord& metadata,
    ReadNode&& read_node,
    ReadLeaf&& read_leaf)
{
    std::vector<uint64_t> targets;
    targets.reserve(leaves.size());
    std::set<kernel::utreexo::Hash> requested;
    const uint8_t forest_rows{TreeRows(metadata.num_leaves)};
    for (const auto& hash : leaves) {
        if (IsEmpty(hash)) return util::Unexpected{ForestError::EMPTY_LEAF};
        if (!requested.insert(hash).second) return util::Unexpected{ForestError::DUPLICATE_LEAF};
        const auto leaf_id{read_leaf(hash)};
        if (!leaf_id) return util::Unexpected{ForestError::MISSING_LEAF};
        const auto position{GetPosition(*leaf_id, metadata, read_node)};
        if (!position) return util::Unexpected{ForestError::MISSING_NODE};
        targets.push_back(Translate(*position, forest_rows, MAX_FOREST_ROWS));
    }
    return targets;
}

template <typename ReadNode, typename ReadLeaf>
util::Expected<kernel::utreexo::Proof, ForestError> ProveFromDisk(
    std::span<const kernel::utreexo::Hash> leaves,
    const MetadataRecord& metadata,
    ReadNode&& read_node,
    ReadLeaf&& read_leaf)
{
    kernel::utreexo::Proof proof;
    proof.targets.reserve(leaves.size());
    std::vector<uint64_t> internal_targets;
    internal_targets.reserve(leaves.size());
    std::set<kernel::utreexo::Hash> requested;
    const uint8_t forest_rows{TreeRows(metadata.num_leaves)};

    for (const auto& hash : leaves) {
        if (IsEmpty(hash)) return util::Unexpected{ForestError::EMPTY_LEAF};
        if (!requested.insert(hash).second) return util::Unexpected{ForestError::DUPLICATE_LEAF};
        const auto leaf_id{read_leaf(hash)};
        if (!leaf_id) return util::Unexpected{ForestError::MISSING_LEAF};
        const auto position{GetPosition(*leaf_id, metadata, read_node)};
        if (!position) return util::Unexpected{ForestError::MISSING_NODE};
        internal_targets.push_back(*position);
        proof.targets.push_back(Translate(*position, forest_rows, MAX_FOREST_ROWS));
    }

    const std::vector<uint64_t> positions{
        ProofPositions(internal_targets, metadata.num_leaves, forest_rows)};
    proof.hashes.reserve(positions.size());
    for (const uint64_t position : positions) {
        const auto node{GetNodeAtPosition(position, metadata, read_node)};
        if (!node) return util::Unexpected{ForestError::MISSING_NODE};
        proof.hashes.push_back(node->hash);
    }
    return proof;
}

} // namespace

class ForestStore::Impl
{
private:
    struct CacheEntry {
        NodeRecord record;
        std::list<uint64_t>::iterator position;
    };

    fs::path m_path;
    bool m_memory;
    std::unique_ptr<CDBWrapper> m_db;
    size_t m_undo_retention;
    MetadataRecord m_metadata;
    kernel::utreexo::Stump m_stump;
    size_t m_node_cache_capacity;
    mutable std::list<uint64_t> m_node_lru;
    mutable std::unordered_map<uint64_t, CacheEntry> m_node_cache;
    mutable ForestStoreStats m_stats;
    mutable std::array<uint64_t, PROOF_LATENCY_BUCKETS_US.size() + 1> m_proof_histogram{};
    bool m_recording{false};

    uint64_t WriteBatchTimed(CDBBatch& batch, bool sync)
    {
        const auto start{SteadyClock::now()};
        m_db->WriteBatch(batch, sync);
        const uint64_t elapsed{ElapsedMicros(start)};
        ++m_stats.write_batches;
        if (sync) ++m_stats.sync_batches;
        m_stats.db_write_total_us += elapsed;
        m_stats.db_write_max_us = std::max(m_stats.db_write_max_us, elapsed);
        if (elapsed >= static_cast<uint64_t>(
                Ticks<std::chrono::microseconds>(WRITE_STALL_THRESHOLD))) {
            ++m_stats.write_stalls;
        }
        return elapsed;
    }

    void RecordProof(uint64_t elapsed, bool success) const
    {
        ++m_stats.proof_calls;
        if (!success) ++m_stats.proof_failures;
        m_stats.proof_total_us += elapsed;
        m_stats.proof_max_us = std::max(m_stats.proof_max_us, elapsed);
        const auto bucket{std::ranges::lower_bound(PROOF_LATENCY_BUCKETS_US, elapsed)};
        ++m_proof_histogram[static_cast<size_t>(bucket - PROOF_LATENCY_BUCKETS_US.begin())];
    }

    uint64_t ProofPercentile(uint64_t percentile) const
    {
        if (m_stats.proof_calls == 0) return 0;
        const uint64_t target{(m_stats.proof_calls * percentile + 99) / 100};
        uint64_t seen{0};
        for (size_t i{0}; i < m_proof_histogram.size(); ++i) {
            seen += m_proof_histogram[i];
            if (seen < target) continue;
            return i < PROOF_LATENCY_BUCKETS_US.size() ?
                PROOF_LATENCY_BUCKETS_US[i] : m_stats.proof_max_us;
        }
        return m_stats.proof_max_us;
    }

    uint64_t DiskUsage() const
    {
        if (m_memory) return 0;
        uint64_t bytes{0};
        std::error_code error;
        for (auto it{fs::recursive_directory_iterator(m_path, error)};
             !error && it != fs::recursive_directory_iterator(); it.increment(error)) {
            if (!it->is_regular_file(error) || error) continue;
            const uintmax_t file_size{it->file_size(error)};
            if (error) break;
            bytes += file_size;
        }
        return bytes;
    }

    void AddLevelDBStats(ForestStoreStats& stats) const
    {
        const auto property{m_db->GetProperty("leveldb.stats")};
        if (!property) return;
        std::istringstream lines{*property};
        std::string line;
        while (std::getline(lines, line)) {
            std::istringstream values{line};
            int level{0};
            uint64_t files{0};
            double size_mb{0};
            double time_seconds{0};
            double read_mb{0};
            double write_mb{0};
            if (!(values >> level >> files >> size_mb >> time_seconds >> read_mb >> write_mb)) {
                continue;
            }
            stats.leveldb_files += files;
            stats.leveldb_table_bytes += static_cast<uint64_t>(std::llround(size_mb * 1_MiB));
            stats.compaction_total_us +=
                static_cast<uint64_t>(std::llround(time_seconds * 1'000'000));
            stats.compaction_read_bytes += static_cast<uint64_t>(std::llround(read_mb * 1_MiB));
            stats.compaction_write_bytes += static_cast<uint64_t>(std::llround(write_mb * 1_MiB));
        }
    }

    void CacheNode(uint64_t id, const NodeRecord& record) const
    {
        if (m_node_cache_capacity == 0) return;
        if (const auto found{m_node_cache.find(id)}; found != m_node_cache.end()) {
            found->second.record = record;
            m_node_lru.splice(m_node_lru.begin(), m_node_lru, found->second.position);
            return;
        }
        while (m_node_cache.size() >= m_node_cache_capacity) {
            const uint64_t expired{m_node_lru.back()};
            m_node_lru.pop_back();
            m_node_cache.erase(expired);
            ++m_stats.cache_evictions;
        }
        m_node_lru.push_front(id);
        m_node_cache.emplace(id, CacheEntry{record, m_node_lru.begin()});
    }

    void EraseCachedNode(uint64_t id) const
    {
        const auto found{m_node_cache.find(id)};
        if (found == m_node_cache.end()) return;
        m_node_lru.erase(found->second.position);
        m_node_cache.erase(found);
    }

    std::optional<NodeRecord> ReadNode(uint64_t id) const
    {
        if (id == 0) return std::nullopt;
        if (const auto found{m_node_cache.find(id)}; found != m_node_cache.end()) {
            ++m_stats.cache_hits;
            m_node_lru.splice(m_node_lru.begin(), m_node_lru, found->second.position);
            return found->second.record;
        }
        ++m_stats.cache_misses;
        ++m_stats.node_db_reads;
        NodeRecord record;
        if (!m_db->Read(NodeKey(id), record)) return std::nullopt;
        CacheNode(id, record);
        return record;
    }

    std::optional<uint64_t> ReadLeaf(const kernel::utreexo::Hash& hash) const
    {
        ++m_stats.leaf_db_reads;
        uint64_t id{0};
        if (!m_db->Read(LeafKey(hash), id) || id == 0) return std::nullopt;
        return id;
    }

    void SetMetadata(MetadataRecord metadata)
    {
        m_metadata = std::move(metadata);
        m_stump.num_leaves = m_metadata.num_leaves;
        m_stump.roots = m_metadata.root_hashes;
    }

    class WorkingState
    {
    private:
        Impl& m_base;
        MetadataRecord m_metadata;
        std::map<uint64_t, std::optional<NodeRecord>> m_nodes;
        std::map<uint64_t, std::optional<NodeRecord>> m_original_nodes;
        std::map<kernel::utreexo::Hash, std::optional<uint64_t>> m_leaves;
        std::map<kernel::utreexo::Hash, std::optional<uint64_t>> m_original_leaves;

        [[noreturn]] static void Corrupt(const std::string& message)
        {
            throw std::runtime_error{"corrupt Forest: " + message};
        }

        std::optional<NodeRecord> ReadNode(uint64_t id) const
        {
            if (const auto found{m_nodes.find(id)}; found != m_nodes.end()) return found->second;
            return m_base.ReadNode(id);
        }

        NodeRecord RequireNode(uint64_t id) const
        {
            const auto node{ReadNode(id)};
            if (!node) Corrupt("missing node " + std::to_string(id));
            return *node;
        }

        std::optional<uint64_t> ReadLeaf(const kernel::utreexo::Hash& hash) const
        {
            if (const auto found{m_leaves.find(hash)}; found != m_leaves.end()) return found->second;
            return m_base.ReadLeaf(hash);
        }

        void CaptureNode(uint64_t id)
        {
            if (m_original_nodes.contains(id)) return;
            m_original_nodes.emplace(id, m_base.ReadNode(id));
        }

        void PutNode(uint64_t id, const NodeRecord& record)
        {
            if (!ReadNode(id)) Corrupt("updating missing node " + std::to_string(id));
            CaptureNode(id);
            m_nodes[id] = record;
        }

        uint64_t NewNode(const kernel::utreexo::Hash& hash, bool leaf = false)
        {
            if (m_metadata.next_node_id == 0) Corrupt("node id overflow");
            const uint64_t id{m_metadata.next_node_id++};
            if (m_base.ReadNode(id)) Corrupt("next node id already exists");
            m_original_nodes.emplace(id, std::nullopt);
            m_nodes[id] = NodeRecord{.hash = hash, .leaf = leaf};
            ++m_metadata.node_count;
            return id;
        }

        void EraseNode(uint64_t id)
        {
            if (!ReadNode(id)) Corrupt("erasing missing node " + std::to_string(id));
            CaptureNode(id);
            m_nodes[id] = std::nullopt;
            if (m_metadata.node_count == 0) Corrupt("node count underflow");
            --m_metadata.node_count;
        }

        void PutLeaf(const kernel::utreexo::Hash& hash, std::optional<uint64_t> id)
        {
            const auto before{ReadLeaf(hash)};
            if (!m_original_leaves.contains(hash)) {
                m_original_leaves.emplace(hash, m_base.ReadLeaf(hash));
            }
            m_leaves[hash] = id;
            if (!before && id) {
                ++m_metadata.live_leaves;
            } else if (before && !id) {
                if (m_metadata.live_leaves == 0) Corrupt("leaf count underflow");
                --m_metadata.live_leaves;
            }
        }

        void DeleteNode(uint64_t id, bool rehash)
        {
            const NodeRecord node{RequireNode(id)};
            if (!node.leaf) Corrupt("deletion target is not a leaf");
            if (node.parent == 0) {
                const auto root{std::ranges::find(m_metadata.roots, id)};
                if (root == m_metadata.roots.end()) Corrupt("root leaf is not indexed as a root");
                *root = NewNode({});
                EraseNode(id);
                return;
            }

            const uint64_t parent_id{node.parent};
            const NodeRecord parent{RequireNode(parent_id)};
            uint64_t sibling_id{0};
            if (parent.left == id) {
                sibling_id = parent.right;
            } else if (parent.right == id) {
                sibling_id = parent.left;
            } else {
                Corrupt("parent does not reference deletion target");
            }
            NodeRecord sibling{RequireNode(sibling_id)};
            const uint64_t grandparent_id{parent.parent};
            sibling.parent = grandparent_id;
            PutNode(sibling_id, sibling);

            if (grandparent_id == 0) {
                const auto root{std::ranges::find(m_metadata.roots, parent_id)};
                if (root == m_metadata.roots.end()) Corrupt("parent is not indexed as a root");
                *root = sibling_id;
                EraseNode(id);
                EraseNode(parent_id);
                return;
            }

            NodeRecord grandparent{RequireNode(grandparent_id)};
            if (grandparent.left == parent_id) {
                grandparent.left = sibling_id;
            } else if (grandparent.right == parent_id) {
                grandparent.right = sibling_id;
            } else {
                Corrupt("grandparent does not reference parent");
            }
            PutNode(grandparent_id, grandparent);

            if (rehash) {
                for (uint64_t current_id{grandparent_id}; current_id != 0;) {
                    NodeRecord current{RequireNode(current_id)};
                    const NodeRecord left{RequireNode(current.left)};
                    const NodeRecord right{RequireNode(current.right)};
                    current.hash = kernel::utreexo::ParentHash(left.hash, right.hash);
                    PutNode(current_id, current);
                    current_id = current.parent;
                }
            }
            EraseNode(id);
            EraseNode(parent_id);
        }

        void AddLeaf(const kernel::utreexo::Hash& hash, bool rehash)
        {
            uint64_t node_id{NewNode(hash, /*leaf=*/true)};
            PutLeaf(hash, node_id);

            uint64_t leaves{m_metadata.num_leaves};
            while ((leaves & 1) != 0) {
                if (m_metadata.roots.empty()) Corrupt("missing root while appending leaf");
                const uint64_t root_id{m_metadata.roots.back()};
                m_metadata.roots.pop_back();
                NodeRecord root{RequireNode(root_id)};
                if (IsEmpty(root.hash) && !root.leaf && root.left == 0 && root.right == 0) {
                    EraseNode(root_id);
                    leaves >>= 1;
                    continue;
                }

                NodeRecord node{RequireNode(node_id)};
                const uint64_t parent_id{NewNode(rehash ?
                    kernel::utreexo::ParentHash(root.hash, node.hash) : kernel::utreexo::Hash{})};
                NodeRecord parent{RequireNode(parent_id)};
                parent.left = root_id;
                parent.right = node_id;
                PutNode(parent_id, parent);
                root.parent = parent_id;
                node.parent = parent_id;
                PutNode(root_id, root);
                PutNode(node_id, node);
                node_id = parent_id;
                leaves >>= 1;
            }
            m_metadata.roots.push_back(node_id);
            ++m_metadata.num_leaves;
        }

        void RefreshRoots()
        {
            m_metadata.root_hashes.clear();
            m_metadata.root_hashes.reserve(m_metadata.roots.size());
            for (const uint64_t id : m_metadata.roots) {
                m_metadata.root_hashes.push_back(RequireNode(id).hash);
            }
        }

    public:
        explicit WorkingState(Impl& base) : m_base{base}, m_metadata{base.m_metadata} {}

        util::Expected<void, ForestError> Modify(
            std::span<const kernel::utreexo::Hash> deletions,
            std::span<const kernel::utreexo::Hash> additions,
            bool rehash)
        {
            if (additions.size() > kernel::utreexo::MAX_NUM_LEAVES - m_metadata.num_leaves) {
                return util::Unexpected{ForestError::LEAF_COUNT_OVERFLOW};
            }

            std::set<kernel::utreexo::Hash> deleted;
            std::vector<std::pair<uint64_t, uint64_t>> deletion_nodes;
            deletion_nodes.reserve(deletions.size());
            for (const auto& hash : deletions) {
                if (IsEmpty(hash)) return util::Unexpected{ForestError::EMPTY_LEAF};
                if (!deleted.insert(hash).second) return util::Unexpected{ForestError::DUPLICATE_LEAF};
                const auto leaf_id{ReadLeaf(hash)};
                if (!leaf_id) return util::Unexpected{ForestError::MISSING_LEAF};
                const auto position{GetPosition(*leaf_id, m_metadata,
                    [&](uint64_t id) { return ReadNode(id); })};
                if (!position) return util::Unexpected{ForestError::MISSING_NODE};
                deletion_nodes.emplace_back(*position, *leaf_id);
            }

            std::set<kernel::utreexo::Hash> added;
            for (const auto& hash : additions) {
                if (IsEmpty(hash)) return util::Unexpected{ForestError::EMPTY_LEAF};
                if (!added.insert(hash).second) return util::Unexpected{ForestError::DUPLICATE_LEAF};
                if (ReadLeaf(hash) && !deleted.contains(hash)) {
                    return util::Unexpected{ForestError::DUPLICATE_LEAF};
                }
            }

            std::sort(deletion_nodes.begin(), deletion_nodes.end());
            for (const auto& [position, id] : deletion_nodes) {
                (void)position;
                const NodeRecord node{RequireNode(id)};
                PutLeaf(node.hash, std::nullopt);
                DeleteNode(id, rehash);
            }
            for (const auto& hash : additions) AddLeaf(hash, rehash);
            RefreshRoots();
            return {};
        }

        void Commit(const uint256& block_hash, int height)
        {
            UndoRecord undo{.previous = m_base.m_metadata, .nodes = {}, .leaves = {}};
            // The retained undo chain lives only in current metadata. Copying it
            // into every UndoRecord would make each block's undo grow linearly.
            undo.previous.undo_hashes.clear();
            undo.nodes.reserve(m_original_nodes.size());
            for (const auto& [id, original] : m_original_nodes) {
                undo.nodes.push_back(NodeUndo{
                    .id = id,
                    .existed = original.has_value(),
                    .record = original.value_or(NodeRecord{}),
                });
            }
            undo.leaves.reserve(m_original_leaves.size());
            for (const auto& [hash, original] : m_original_leaves) {
                undo.leaves.push_back(LeafUndo{
                    .hash = hash,
                    .existed = original.has_value(),
                    .id = original.value_or(0),
                });
            }

            m_metadata.block_hash = block_hash;
            m_metadata.height = height;
            m_metadata.undo_hashes = m_base.m_metadata.undo_hashes;
            m_metadata.undo_hashes.push_back(block_hash);

            CDBBatch batch(*m_base.m_db);
            for (const auto& [id, record] : m_nodes) {
                if (record) {
                    batch.Write(NodeKey(id), *record);
                } else {
                    batch.Erase(NodeKey(id));
                }
            }
            for (const auto& [hash, id] : m_leaves) {
                if (id) {
                    batch.Write(LeafKey(hash), *id);
                } else {
                    batch.Erase(LeafKey(hash));
                }
            }
            batch.Write(UndoKey(block_hash), undo);
            batch.Write(UndoRecordingKey(block_hash), m_base.m_recording);
            batch.Write(DB_METADATA, m_metadata);
            batch.Write(DB_FORMAT, FOREST_STORE_FORMAT);
            m_base.WriteBatchTimed(batch, /*sync=*/false);
            m_base.m_stats.node_writes += m_nodes.size();
            m_base.m_stats.leaf_writes += m_leaves.size();

            m_base.SetMetadata(m_metadata);
            for (const auto& [id, record] : m_nodes) {
                m_base.EraseCachedNode(id);
                if (record) m_base.CacheNode(id, *record);
            }
        }
    };

public:
    Impl(const fs::path& path, size_t cache_size, bool memory, bool wipe, size_t undo_retention)
        : m_path{path},
          m_memory{memory},
          m_db{std::make_unique<CDBWrapper>(DBParams{
              .path = path,
              .cache_bytes = cache_size / 2,
              .memory_only = memory,
              .wipe_data = wipe,
              .obfuscate = false,
              .bloom_filter = true,
          })},
          m_undo_retention{std::max<size_t>(1, undo_retention)},
          m_node_cache_capacity{(cache_size - cache_size / 2) / NODE_CACHE_ENTRY_BYTES}
    {
    }

    util::Expected<void, std::string> Load()
    {
        try {
            uint32_t format{0};
            const bool have_format{m_db->Read(DB_FORMAT, format)};
            MetadataRecord metadata;
            const bool have_metadata{m_db->Read(DB_METADATA, metadata)};
            bool recording{false};
            m_db->Read(DB_RECORDING, recording);
            if (!have_format && !have_metadata) {
                CDBBatch batch(*m_db);
                batch.Write(DB_FORMAT, FOREST_STORE_FORMAT);
                batch.Write(DB_METADATA, MetadataRecord{});
                WriteBatchTimed(batch, /*sync=*/true);
                SetMetadata({});
                m_recording = false;
                m_node_cache.clear();
                m_node_lru.clear();
                return {};
            }
            if (!have_format || format != FOREST_STORE_FORMAT || !have_metadata) {
                return util::Unexpected{std::string{
                    "unsupported or incomplete Forest store format; rebuild the Utreexo index"}};
            }
            if ((metadata.height < 0) != metadata.block_hash.IsNull()) {
                return util::Unexpected{std::string{"invalid Forest tip marker"}};
            }
            if (metadata.roots.size() != metadata.root_hashes.size() ||
                metadata.roots.size() != static_cast<size_t>(std::popcount(metadata.num_leaves))) {
                return util::Unexpected{std::string{"Forest root shape mismatch"}};
            }
            if (metadata.next_node_id == 0 || metadata.node_count >= metadata.next_node_id ||
                metadata.live_leaves > metadata.node_count ||
                metadata.live_leaves > metadata.num_leaves) {
                return util::Unexpected{std::string{"invalid Forest counters"}};
            }
            if (!recording) {
                kernel::utreexo::Stump stump{
                    .num_leaves = metadata.num_leaves,
                    .roots = metadata.root_hashes,
                };
                if (const auto valid{stump.Validate()}; !valid) {
                    return util::Unexpected{std::string{"invalid persisted Forest Stump: "} +
                        std::string{kernel::utreexo::ErrorString(valid.error())}};
                }
            }

            m_node_cache.clear();
            m_node_lru.clear();
            for (size_t i{0}; i < metadata.roots.size(); ++i) {
                const auto root{ReadNode(metadata.roots[i])};
                if (!root || root->parent != 0 ||
                    (!recording && root->hash != metadata.root_hashes[i])) {
                    return util::Unexpected{std::string{"invalid Forest root record"}};
                }
                if (!recording && IsEmpty(root->hash) &&
                    (root->leaf || root->left != 0 || root->right != 0)) {
                    return util::Unexpected{std::string{"invalid empty Forest root"}};
                }
            }
            if (metadata.undo_hashes.size() > static_cast<size_t>(metadata.height + 1)) {
                return util::Unexpected{std::string{"Forest undo chain is longer than its height"}};
            }
            if (!metadata.undo_hashes.empty() &&
                metadata.undo_hashes.back() != metadata.block_hash) {
                return util::Unexpected{std::string{"Forest undo chain does not end at its tip"}};
            }
            SetMetadata(std::move(metadata));
            m_recording = recording;
            return {};
        } catch (const std::exception& e) {
            return util::Unexpected{std::string{"loading Forest store failed: "} + e.what()};
        }
    }

    util::Expected<void, std::string> Flush()
    {
        try {
            // A synchronous marker rewrite also flushes every earlier
            // non-synchronous node, leaf, and undo batch in this LevelDB WAL.
            CDBBatch batch(*m_db);
            batch.Write(DB_FORMAT, FOREST_STORE_FORMAT);
            batch.Write(DB_METADATA, m_metadata);
            batch.Write(DB_RECORDING, m_recording);
            WriteBatchTimed(batch, /*sync=*/true);
            return {};
        } catch (const std::exception& e) {
            return util::Unexpected{std::string{"flushing Forest store failed: "} + e.what()};
        }
    }

    util::Expected<kernel::utreexo::Proof, ForestError> Prove(
        std::span<const kernel::utreexo::Hash> leaves) const
    {
        const auto start{SteadyClock::now()};
        if (m_recording) {
            RecordProof(ElapsedMicros(start), /*success=*/false);
            return util::Unexpected{ForestError::RECORDING};
        }
        try {
            auto proof{ProveFromDisk(leaves, m_metadata,
                [&](uint64_t id) { return ReadNode(id); },
                [&](const kernel::utreexo::Hash& hash) { return ReadLeaf(hash); })};
            RecordProof(ElapsedMicros(start), proof.has_value());
            return proof;
        } catch (const std::exception&) {
            RecordProof(ElapsedMicros(start), /*success=*/false);
            return util::Unexpected{ForestError::MISSING_NODE};
        }
    }

    util::Expected<std::vector<uint64_t>, ForestError> GetLeafPositions(
        std::span<const kernel::utreexo::Hash> leaves) const
    {
        try {
            return LeafPositionsFromDisk(leaves, m_metadata,
                [&](uint64_t id) { return ReadNode(id); },
                [&](const kernel::utreexo::Hash& hash) { return ReadLeaf(hash); });
        } catch (const std::exception&) {
            return util::Unexpected{ForestError::MISSING_NODE};
        }
    }

    util::Expected<kernel::utreexo::Proof, std::string> Apply(
        const uint256& block_hash,
        int height,
        std::span<const kernel::utreexo::Hash> deletions,
        std::span<const kernel::utreexo::Hash> additions)
    {
        const auto apply_start{SteadyClock::now()};
        if (m_recording) {
            return util::Unexpected{std::string{"cannot apply proof-producing update while Forest is recording"}};
        }
        if (height != m_metadata.height + 1 || block_hash.IsNull()) {
            return util::Unexpected{std::string{"unexpected Forest append height or null block hash"}};
        }
        const auto proof{Prove(deletions)};
        if (!proof) {
            return util::Unexpected{std::string{"cannot prove Forest deletions: "} +
                std::string{ForestErrorString(proof.error())}};
        }
        try {
            WorkingState working{*this};
            const auto modify_start{SteadyClock::now()};
            const auto modified{working.Modify(deletions, additions, /*rehash=*/true)};
            const uint64_t modify_us{ElapsedMicros(modify_start)};
            ++m_stats.modify_calls;
            m_stats.modify_total_us += modify_us;
            m_stats.modify_max_us = std::max(m_stats.modify_max_us, modify_us);
            if (!modified) {
                return util::Unexpected{std::string{"cannot modify Forest: "} +
                    std::string{ForestErrorString(modified.error())}};
            }
            working.Commit(block_hash, height);
            const uint64_t apply_us{ElapsedMicros(apply_start)};
            ++m_stats.apply_calls;
            m_stats.apply_total_us += apply_us;
            m_stats.apply_max_us = std::max(m_stats.apply_max_us, apply_us);
            return *proof;
        } catch (const std::exception& e) {
            const auto loaded{Load()};
            const std::string suffix{loaded ? "" : "; reload also failed: " + loaded.error()};
            return util::Unexpected{std::string{"committing Forest update failed: "} +
                e.what() + suffix};
        }
    }

    util::Expected<void, std::string> StartRecording()
    {
        if (m_recording) return {};
        try {
            // The current hashes are already durable before this synchronous
            // marker is published. Record mode keeps the topology and leaf
            // map, permits interior hashes to become stale, and reconstructs
            // every one of them in FinishRecording(). This is equally safe
            // for an empty Forest and for a fully hashed partial bootstrap.
            CDBBatch batch(*m_db);
            batch.Write(DB_RECORDING, true);
            WriteBatchTimed(batch, /*sync=*/true);
            m_recording = true;
            return {};
        } catch (const std::exception& e) {
            return util::Unexpected{std::string{"starting Forest record mode failed: "} + e.what()};
        }
    }

    util::Expected<void, std::string> Record(
        const uint256& block_hash,
        int height,
        std::span<const kernel::utreexo::Hash> deletions,
        std::span<const kernel::utreexo::Hash> additions)
    {
        const auto start{SteadyClock::now()};
        if (!m_recording) {
            return util::Unexpected{std::string{"Forest is not in record mode"}};
        }
        if (height != m_metadata.height + 1 || block_hash.IsNull()) {
            return util::Unexpected{std::string{"unexpected Forest record height or null block hash"}};
        }
        try {
            WorkingState working{*this};
            const auto modify_start{SteadyClock::now()};
            const auto modified{working.Modify(deletions, additions, /*rehash=*/false)};
            const uint64_t modify_us{ElapsedMicros(modify_start)};
            ++m_stats.modify_calls;
            m_stats.modify_total_us += modify_us;
            m_stats.modify_max_us = std::max(m_stats.modify_max_us, modify_us);
            if (!modified) {
                return util::Unexpected{std::string{"cannot record Forest: "} +
                    std::string{ForestErrorString(modified.error())}};
            }
            working.Commit(block_hash, height);
            const uint64_t elapsed{ElapsedMicros(start)};
            ++m_stats.record_calls;
            m_stats.record_total_us += elapsed;
            m_stats.record_max_us = std::max(m_stats.record_max_us, elapsed);
            return {};
        } catch (const std::exception& e) {
            const auto loaded{Load()};
            const std::string suffix{loaded ? "" : "; reload also failed: " + loaded.error()};
            return util::Unexpected{std::string{"recording Forest update failed: "} +
                e.what() + suffix};
        }
    }

    util::Expected<void, std::string> FinishRecording()
    {
        if (!m_recording) {
            return util::Unexpected{std::string{"Forest is not in record mode"}};
        }
        const auto start{SteadyClock::now()};
        uint64_t scanned{0};
        uint64_t rehashed{0};
        constexpr size_t BATCH_NODES{4096};
        try {
            LogInfo("Utreexo Forest record mode complete at height %d; hashing %u live nodes\n",
                    m_metadata.height, m_metadata.node_count);
            m_node_cache.clear();
            m_node_lru.clear();
            auto batch{std::make_unique<CDBBatch>(*m_db)};
            size_t pending{0};
            auto flush = [&] {
                if (pending == 0) return;
                WriteBatchTimed(*batch, /*sync=*/false);
                m_stats.node_writes += pending;
                pending = 0;
                batch = std::make_unique<CDBBatch>(*m_db);
            };
            auto last_log{SteadyClock::now()};
            std::function<kernel::utreexo::Hash(uint64_t, uint64_t, uint8_t)> hash_node;
            hash_node = [&](uint64_t id, uint64_t parent, uint8_t depth) -> kernel::utreexo::Hash {
                if (depth > MAX_FOREST_ROWS) {
                    throw std::runtime_error{"Forest depth exceeds HashAll limit"};
                }
                auto stored{ReadNode(id)};
                if (!stored) throw std::runtime_error{"missing Forest node during HashAll"};
                NodeRecord node{*stored};
                if (node.parent != parent) {
                    throw std::runtime_error{"Forest child has inconsistent parent during HashAll"};
                }
                ++scanned;
                if (!node.leaf && (node.left != 0 || node.right != 0)) {
                    if (node.left == 0 || node.right == 0) {
                        throw std::runtime_error{"interior Forest node has one child"};
                    }
                    const auto left{hash_node(node.left, id, depth + 1)};
                    const auto right{hash_node(node.right, id, depth + 1)};
                    const auto hash{kernel::utreexo::ParentHash(left, right)};
                    if (node.hash != hash) {
                        node.hash = hash;
                        batch->Write(NodeKey(id), node);
                        CacheNode(id, node);
                        ++pending;
                        ++rehashed;
                        if (pending >= BATCH_NODES) flush();
                    }
                } else if (!node.leaf &&
                           (!IsEmpty(node.hash) || node.left != 0 || node.right != 0)) {
                    throw std::runtime_error{"invalid empty Forest node during HashAll"};
                }

                if (SteadyClock::now() - last_log >= 30s) {
                    LogInfo("Utreexo Forest HashAll: scanned=%u/%u rehashed=%u elapsed=%.1f min\n",
                            scanned, m_metadata.node_count, rehashed,
                            Ticks<SecondsDouble>(SteadyClock::now() - start) / 60);
                    last_log = SteadyClock::now();
                }
                return node.hash;
            };

            m_metadata.root_hashes.clear();
            m_metadata.root_hashes.reserve(m_metadata.roots.size());
            for (const uint64_t id : m_metadata.roots) {
                const auto root{ReadNode(id)};
                if (!root || root->parent != 0) {
                    return util::Unexpected{std::string{"invalid Forest root after HashAll"}};
                }
                m_metadata.root_hashes.push_back(hash_node(id, /*parent=*/0, /*depth=*/0));
            }
            flush();
            if (scanned != m_metadata.node_count) {
                return util::Unexpected{std::string{"Forest contains unreachable nodes after HashAll"}};
            }
            kernel::utreexo::Stump stump{
                .num_leaves = m_metadata.num_leaves,
                .roots = m_metadata.root_hashes,
            };
            if (const auto valid{stump.Validate()}; !valid) {
                return util::Unexpected{std::string{"invalid Forest Stump after HashAll: "} +
                    std::string{kernel::utreexo::ErrorString(valid.error())}};
            }

            CDBBatch finish(*m_db);
            finish.Write(DB_METADATA, m_metadata);
            finish.Write(DB_RECORDING, false);
            WriteBatchTimed(finish, /*sync=*/true);
            m_recording = false;
            SetMetadata(m_metadata);
            const uint64_t elapsed{ElapsedMicros(start)};
            ++m_stats.hash_all_calls;
            m_stats.hash_all_nodes += scanned;
            m_stats.hash_all_total_us += elapsed;
            m_stats.hash_all_max_us = std::max(m_stats.hash_all_max_us, elapsed);
            LogInfo("Utreexo Forest HashAll complete: scanned=%u rehashed=%u elapsed=%.1f min\n",
                    scanned, rehashed, static_cast<double>(elapsed) / 60'000'000);
            return {};
        } catch (const std::exception& e) {
            const auto loaded{Load()};
            const std::string suffix{loaded ? "" : "; reload also failed: " + loaded.error()};
            return util::Unexpected{std::string{"finishing Forest record mode failed: "} +
                e.what() + suffix};
        }
    }

    util::Expected<void, std::string> Rewind(const uint256& expected_block_hash)
    {
        if (m_metadata.height < 0 || m_metadata.block_hash != expected_block_hash) {
            return util::Unexpected{std::string{"unexpected Forest rewind tip"}};
        }
        try {
            UndoRecord undo;
            if (!m_db->Read(UndoKey(expected_block_hash), undo)) {
                return util::Unexpected{std::string{"missing Forest undo for "} +
                    expected_block_hash.ToString()};
            }
            if (m_metadata.undo_hashes.empty() ||
                m_metadata.undo_hashes.back() != expected_block_hash) {
                return util::Unexpected{std::string{"Forest undo chain does not contain its tip"}};
            }
            undo.previous.undo_hashes = m_metadata.undo_hashes;
            undo.previous.undo_hashes.pop_back();
            bool previous_recording{false};
            m_db->Read(UndoRecordingKey(expected_block_hash), previous_recording);

            CDBBatch batch(*m_db);
            for (const NodeUndo& entry : undo.nodes) {
                if (entry.existed) {
                    batch.Write(NodeKey(entry.id), entry.record);
                } else {
                    batch.Erase(NodeKey(entry.id));
                }
            }
            for (const LeafUndo& entry : undo.leaves) {
                if (entry.existed) {
                    batch.Write(LeafKey(entry.hash), entry.id);
                } else {
                    batch.Erase(LeafKey(entry.hash));
                }
            }
            batch.Write(DB_METADATA, undo.previous);
            batch.Write(DB_RECORDING, previous_recording);
            batch.Erase(UndoKey(expected_block_hash));
            batch.Erase(UndoRecordingKey(expected_block_hash));
            WriteBatchTimed(batch, /*sync=*/false);
            m_stats.node_writes += undo.nodes.size();
            m_stats.leaf_writes += undo.leaves.size();
            m_node_cache.clear();
            m_node_lru.clear();
            SetMetadata(std::move(undo.previous));
            m_recording = previous_recording;
            return {};
        } catch (const std::exception& e) {
            const auto loaded{Load()};
            const std::string suffix{loaded ? "" : "; reload also failed: " + loaded.error()};
            return util::Unexpected{std::string{"rewinding Forest failed: "} + e.what() + suffix};
        }
    }

    util::Expected<void, std::string> PruneUndo(
        const uint256& committed_block_hash, int committed_height)
    {
        if (committed_height < 0) {
            return util::Unexpected{std::string{"committed Forest height is outside the retained chain"}};
        }
        // During a reorg the durable BaseIndex marker can temporarily be
        // higher than, or on a different branch from, the working Forest.
        // Nothing is safe to prune until a later commit moves that marker.
        if (committed_height > m_metadata.height) return {};
        if (m_metadata.undo_hashes.empty()) {
            if (committed_height == m_metadata.height &&
                committed_block_hash == m_metadata.block_hash) return {};
            return {};
        }

        const int first_height{m_metadata.height -
            static_cast<int>(m_metadata.undo_hashes.size()) + 1};
        if (committed_height >= first_height) {
            const size_t committed_index{static_cast<size_t>(committed_height - first_height)};
            if (committed_index >= m_metadata.undo_hashes.size() ||
                m_metadata.undo_hashes[committed_index] != committed_block_hash) {
                return {};
            }
        } else {
            return {};
        }

        const int keep_from{std::max(0, committed_height -
            static_cast<int>(m_undo_retention) + 1)};
        if (keep_from <= first_height) return {};
        const size_t erase_count{std::min(
            static_cast<size_t>(keep_from - first_height), m_metadata.undo_hashes.size())};
        if (erase_count == 0) return {};

        try {
            CDBBatch batch(*m_db);
            for (size_t i{0}; i < erase_count; ++i) {
                batch.Erase(UndoKey(m_metadata.undo_hashes[i]));
                batch.Erase(UndoRecordingKey(m_metadata.undo_hashes[i]));
            }
            m_metadata.undo_hashes.erase(
                m_metadata.undo_hashes.begin(), m_metadata.undo_hashes.begin() + erase_count);
            batch.Write(DB_METADATA, m_metadata);
            WriteBatchTimed(batch, /*sync=*/false);
            return {};
        } catch (const std::exception& e) {
            const auto loaded{Load()};
            const std::string suffix{loaded ? "" : "; reload also failed: " + loaded.error()};
            return util::Unexpected{std::string{"pruning Forest undo failed: "} +
                e.what() + suffix};
        }
    }

    const kernel::utreexo::Stump& GetStump() const { return m_stump; }
    uint64_t GetNumLeaves() const { return m_metadata.num_leaves; }
    const uint256& GetBlockHash() const { return m_metadata.block_hash; }
    int GetHeight() const { return m_metadata.height; }
    bool IsRecording() const { return m_recording; }
    uint64_t NodeCount() const { return m_metadata.node_count; }
    uint64_t LeafCount() const { return m_metadata.live_leaves; }
    size_t UndoCount() const { return m_metadata.undo_hashes.size(); }
    size_t CachedNodeCount() const { return m_node_cache.size(); }
    size_t NodeCacheCapacity() const { return m_node_cache_capacity; }
    ForestStoreStats GetStats() const
    {
        ForestStoreStats stats{m_stats};
        stats.proof_p50_us = ProofPercentile(50);
        stats.proof_p95_us = ProofPercentile(95);
        stats.disk_bytes = DiskUsage();
        stats.db_memory_bytes = m_db->DynamicMemoryUsage();
        AddLevelDBStats(stats);
        return stats;
    }
};

ForestStore::ForestStore(const fs::path& path, size_t cache_size, bool memory, bool wipe,
                         size_t undo_retention)
    : m_impl{std::make_unique<Impl>(path, cache_size, memory, wipe, undo_retention)}
{
}

ForestStore::~ForestStore() = default;

util::Expected<void, std::string> ForestStore::Load() { return m_impl->Load(); }
util::Expected<void, std::string> ForestStore::Flush() { return m_impl->Flush(); }

const kernel::utreexo::Stump& ForestStore::GetStump() const { return m_impl->GetStump(); }
uint64_t ForestStore::GetNumLeaves() const { return m_impl->GetNumLeaves(); }
const uint256& ForestStore::GetBlockHash() const { return m_impl->GetBlockHash(); }
int ForestStore::GetHeight() const { return m_impl->GetHeight(); }
bool ForestStore::IsRecording() const { return m_impl->IsRecording(); }
uint64_t ForestStore::NodeCount() const { return m_impl->NodeCount(); }
uint64_t ForestStore::LeafCount() const { return m_impl->LeafCount(); }
size_t ForestStore::UndoCount() const { return m_impl->UndoCount(); }
size_t ForestStore::CachedNodeCount() const { return m_impl->CachedNodeCount(); }
size_t ForestStore::NodeCacheCapacity() const { return m_impl->NodeCacheCapacity(); }
ForestStoreStats ForestStore::GetStats() const { return m_impl->GetStats(); }

util::Expected<kernel::utreexo::Proof, ForestError> ForestStore::Prove(
    std::span<const kernel::utreexo::Hash> leaves) const
{
    return m_impl->Prove(leaves);
}

util::Expected<std::vector<uint64_t>, ForestError> ForestStore::GetLeafPositions(
    std::span<const kernel::utreexo::Hash> leaves) const
{
    return m_impl->GetLeafPositions(leaves);
}

util::Expected<void, std::string> ForestStore::StartRecording()
{
    return m_impl->StartRecording();
}

util::Expected<void, std::string> ForestStore::Record(
    const uint256& block_hash,
    int height,
    std::span<const kernel::utreexo::Hash> deletions,
    std::span<const kernel::utreexo::Hash> additions)
{
    return m_impl->Record(block_hash, height, deletions, additions);
}

util::Expected<void, std::string> ForestStore::FinishRecording()
{
    return m_impl->FinishRecording();
}

util::Expected<kernel::utreexo::Proof, std::string> ForestStore::Apply(
    const uint256& block_hash,
    int height,
    std::span<const kernel::utreexo::Hash> deletions,
    std::span<const kernel::utreexo::Hash> additions)
{
    return m_impl->Apply(block_hash, height, deletions, additions);
}

util::Expected<void, std::string> ForestStore::Rewind(const uint256& expected_block_hash)
{
    return m_impl->Rewind(expected_block_hash);
}

util::Expected<void, std::string> ForestStore::PruneUndo(
    const uint256& committed_block_hash, int committed_height)
{
    return m_impl->PruneUndo(committed_block_hash, committed_height);
}

} // namespace node::utreexo
