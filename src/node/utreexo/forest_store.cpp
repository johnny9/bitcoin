// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit-license.php.

#include <node/utreexo/forest_store.h>

#include <dbwrapper.h>
#include <kernel/utreexo/hash.h>
#include <kernel/utreexo/proof.h>
#include <kernel/utreexo/stump.h>
#include <node/utreexo/forest.h>
#include <serialize.h>
#include <uint256.h>
#include <util/expected.h>

#include <algorithm>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <set>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace node::utreexo {
namespace {

constexpr uint8_t DB_FORMAT{'V'};
constexpr uint8_t DB_METADATA{'M'};
constexpr uint8_t DB_NODE{'N'};
constexpr uint8_t DB_LEAF{'L'};
constexpr uint8_t DB_UNDO{'U'};
constexpr uint32_t FOREST_STORE_FORMAT{1};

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
    uint64_t next_node_id{1};
    std::vector<uint64_t> roots;
    std::vector<kernel::utreexo::Hash> root_hashes;

    SERIALIZE_METHODS(MetadataRecord, obj)
    {
        READWRITE(obj.block_hash, obj.height, obj.num_leaves, obj.next_node_id,
                  obj.roots, obj.root_hashes);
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

bool IsEmpty(const kernel::utreexo::Hash& hash)
{
    return std::ranges::all_of(hash, [](unsigned char byte) { return byte == 0; });
}

} // namespace

ForestStore::ForestStore(const fs::path& path, size_t cache_size, bool memory, bool wipe)
    : m_db{std::make_unique<CDBWrapper>(DBParams{
          .path = path,
          .cache_bytes = cache_size,
          .memory_only = memory,
          .wipe_data = wipe,
          .obfuscate = false,
          .bloom_filter = true,
      })}
{
}

ForestStore::~ForestStore() = default;

void ForestStore::ClearDirty()
{
    m_forest.m_dirty_nodes.clear();
    m_forest.m_erased_nodes.clear();
    m_forest.m_dirty_leaves.clear();
}

bool ForestStore::LoadNode(
    uint64_t id, uint64_t parent_id, std::shared_ptr<Forest::Node>& node, std::string& error)
{
    if (id == 0 || m_forest.m_nodes.contains(id)) {
        error = "duplicate or null Forest node id";
        return false;
    }

    NodeRecord record;
    if (!m_db->Read(NodeKey(id), record)) {
        error = "missing Forest node " + std::to_string(id);
        return false;
    }
    if (record.parent != parent_id) {
        error = "invalid parent for Forest node " + std::to_string(id);
        return false;
    }

    node = std::make_shared<Forest::Node>();
    node->id = id;
    node->hash = record.hash;
    node->leaf = record.leaf;
    m_forest.m_nodes.emplace(id, node);

    if (record.leaf) {
        if (record.left != 0 || record.right != 0 || IsEmpty(record.hash) ||
            !m_forest.m_leaves.emplace(record.hash, node).second) {
            error = "invalid or duplicate Forest leaf " + std::to_string(id);
            return false;
        }
        uint64_t leaf_id{0};
        if (!m_db->Read(LeafKey(record.hash), leaf_id) || leaf_id != id) {
            error = "invalid Forest leaf lookup for node " + std::to_string(id);
            return false;
        }
        return true;
    }

    if (IsEmpty(record.hash)) {
        if (record.left != 0 || record.right != 0 || parent_id != 0) {
            error = "invalid empty Forest branch " + std::to_string(id);
            return false;
        }
        return true;
    }
    if (record.left == 0 || record.right == 0) {
        error = "incomplete Forest branch " + std::to_string(id);
        return false;
    }
    if (!LoadNode(record.left, id, node->left, error) ||
        !LoadNode(record.right, id, node->right, error)) {
        return false;
    }
    node->left->parent = node;
    node->right->parent = node;
    if (kernel::utreexo::ParentHash(node->left->hash, node->right->hash) != node->hash) {
        error = "hash mismatch for Forest branch " + std::to_string(id);
        return false;
    }
    return true;
}

util::Expected<void, std::string> ForestStore::Load()
{
    try {
        uint32_t format{0};
        const bool have_format{m_db->Read(DB_FORMAT, format)};
        MetadataRecord metadata;
        const bool have_metadata{m_db->Read(DB_METADATA, metadata)};
        if (!have_format && !have_metadata) {
            m_forest.Clear();
            m_block_hash.SetNull();
            m_height = -1;
            CDBBatch batch(*m_db);
            batch.Write(DB_FORMAT, FOREST_STORE_FORMAT);
            batch.Write(DB_METADATA, MetadataRecord{});
            m_db->WriteBatch(batch, /*fSync=*/true);
            ClearDirty();
            return {};
        }
        if (!have_format || format != FOREST_STORE_FORMAT || !have_metadata) {
            return util::Unexpected{std::string{"unsupported or incomplete Forest store format"}};
        }
        if ((metadata.height < 0) != metadata.block_hash.IsNull()) {
            return util::Unexpected{std::string{"invalid Forest tip marker"}};
        }
        if (metadata.roots.size() != metadata.root_hashes.size()) {
            return util::Unexpected{std::string{"Forest root id/hash count mismatch"}};
        }

        m_forest.Clear();
        m_forest.m_stump.num_leaves = metadata.num_leaves;
        m_forest.m_stump.roots = metadata.root_hashes;
        if (const auto valid{m_forest.m_stump.Validate()}; !valid) {
            return util::Unexpected{std::string{"invalid persisted Forest Stump: "} +
                                    std::string{kernel::utreexo::ErrorString(valid.error())}};
        }
        std::string error;
        for (size_t i{0}; i < metadata.roots.size(); ++i) {
            std::shared_ptr<Forest::Node> root;
            if (!LoadNode(metadata.roots[i], /*parent_id=*/0, root, error)) {
                return util::Unexpected{std::move(error)};
            }
            if (root->hash != metadata.root_hashes[i]) {
                return util::Unexpected{std::string{"Forest root hash mismatch"}};
            }
            m_forest.m_roots.push_back(std::move(root));
        }
        if (m_forest.m_roots.size() != static_cast<size_t>(std::popcount(metadata.num_leaves))) {
            return util::Unexpected{std::string{"Forest root shape mismatch"}};
        }
        if (metadata.next_node_id == 0 ||
            (!m_forest.m_nodes.empty() && metadata.next_node_id <= m_forest.m_nodes.rbegin()->first)) {
            return util::Unexpected{std::string{"invalid next Forest node id"}};
        }
        m_forest.m_next_node_id = metadata.next_node_id;
        m_block_hash = metadata.block_hash;
        m_height = metadata.height;
        ClearDirty();
        return {};
    } catch (const std::exception& e) {
        return util::Unexpected{std::string{"loading Forest store failed: "} + e.what()};
    }
}

util::Expected<kernel::utreexo::Proof, ForestError> ForestStore::Prove(
    std::span<const kernel::utreexo::Hash> leaves) const
{
    return m_forest.Prove(leaves);
}

util::Expected<kernel::utreexo::Proof, std::string> ForestStore::Apply(
    const uint256& block_hash,
    int height,
    std::span<const kernel::utreexo::Hash> deletions,
    std::span<const kernel::utreexo::Hash> additions)
{
    if (height != m_height + 1 || block_hash.IsNull()) {
        return util::Unexpected{std::string{"unexpected Forest append height or null block hash"}};
    }
    const auto proof{m_forest.Prove(deletions)};
    if (!proof) {
        return util::Unexpected{std::string{"cannot prove Forest deletions: "} +
                                std::string{ForestErrorString(proof.error())}};
    }

    MetadataRecord previous{
        .block_hash = m_block_hash,
        .height = m_height,
        .num_leaves = m_forest.m_stump.num_leaves,
        .next_node_id = m_forest.m_next_node_id,
        .roots = {},
        .root_hashes = m_forest.m_stump.roots,
    };
    previous.roots.reserve(m_forest.m_roots.size());
    for (const auto& root : m_forest.m_roots) previous.roots.push_back(root->id);
    const auto modified{m_forest.Modify(deletions, additions)};
    if (!modified) {
        return util::Unexpected{std::string{"cannot modify Forest: "} +
                                std::string{ForestErrorString(modified.error())}};
    }

    try {
        UndoRecord undo{.previous = previous, .nodes = {}, .leaves = {}};
        std::set<uint64_t> changed_nodes{m_forest.m_dirty_nodes};
        changed_nodes.insert(m_forest.m_erased_nodes.begin(), m_forest.m_erased_nodes.end());
        undo.nodes.reserve(changed_nodes.size());
        undo.leaves.reserve(m_forest.m_dirty_leaves.size());

        CDBBatch batch(*m_db);
        for (const uint64_t id : changed_nodes) {
            NodeRecord old_record;
            const bool existed{m_db->Read(NodeKey(id), old_record)};
            undo.nodes.push_back(NodeUndo{.id = id, .existed = existed, .record = old_record});
            if (const auto node{m_forest.m_nodes.find(id)}; node != m_forest.m_nodes.end()) {
                const auto parent{node->second->parent.lock()};
                batch.Write(NodeKey(id), NodeRecord{
                    .parent = parent ? parent->id : 0,
                    .left = node->second->left ? node->second->left->id : 0,
                    .right = node->second->right ? node->second->right->id : 0,
                    .hash = node->second->hash,
                    .leaf = node->second->leaf,
                });
            } else {
                batch.Erase(NodeKey(id));
            }
        }
        for (const auto& hash : m_forest.m_dirty_leaves) {
            uint64_t old_id{0};
            const bool existed{m_db->Read(LeafKey(hash), old_id)};
            undo.leaves.push_back(LeafUndo{.hash = hash, .existed = existed, .id = old_id});
            if (const auto leaf{m_forest.m_leaves.find(hash)}; leaf != m_forest.m_leaves.end()) {
                batch.Write(LeafKey(hash), leaf->second->id);
            } else {
                batch.Erase(LeafKey(hash));
            }
        }
        batch.Write(UndoKey(block_hash), undo);
        MetadataRecord current{
            .block_hash = block_hash,
            .height = height,
            .num_leaves = m_forest.m_stump.num_leaves,
            .next_node_id = m_forest.m_next_node_id,
            .roots = {},
            .root_hashes = m_forest.m_stump.roots,
        };
        current.roots.reserve(m_forest.m_roots.size());
        for (const auto& root : m_forest.m_roots) current.roots.push_back(root->id);
        batch.Write(DB_METADATA, current);
        batch.Write(DB_FORMAT, FOREST_STORE_FORMAT);
        m_db->WriteBatch(batch, /*fSync=*/true);
        m_block_hash = block_hash;
        m_height = height;
        ClearDirty();
        return *proof;
    } catch (const std::exception& e) {
        const auto loaded{Load()};
        const std::string suffix{loaded ? "" : "; reload also failed: " + loaded.error()};
        return util::Unexpected{std::string{"committing Forest update failed: "} + e.what() + suffix};
    }
}

util::Expected<void, std::string> ForestStore::Rewind(const uint256& expected_block_hash)
{
    if (m_height < 0 || m_block_hash != expected_block_hash) {
        return util::Unexpected{std::string{"unexpected Forest rewind tip"}};
    }
    try {
        UndoRecord undo;
        if (!m_db->Read(UndoKey(expected_block_hash), undo)) {
            return util::Unexpected{std::string{"missing Forest undo for "} +
                                    expected_block_hash.ToString()};
        }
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
        m_db->WriteBatch(batch, /*fSync=*/true);
        return Load();
    } catch (const std::exception& e) {
        return util::Unexpected{std::string{"rewinding Forest failed: "} + e.what()};
    }
}

} // namespace node::utreexo
