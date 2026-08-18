// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit-license.php.

#include <node/utreexo/forest.h>

#include <kernel/utreexo/hash.h>
#include <kernel/utreexo/proof.h>
#include <kernel/utreexo/stump.h>

#include <algorithm>
#include <bit>
#include <cstdint>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace node::utreexo {
namespace {

constexpr uint8_t MAX_FOREST_ROWS{63};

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
    return static_cast<uint64_t>(width - (static_cast<unsigned __int128>(2) << (forest_rows - row)));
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
    const unsigned __int128 before{static_cast<unsigned __int128>(num_leaves) & (mask << (row + 1))};
    const unsigned __int128 shifted{(before >> row) | (mask << (forest_rows + 1 - row))};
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

} // namespace

std::string_view ForestErrorString(ForestError error)
{
    switch (error) {
    case ForestError::EMPTY_LEAF: return "empty leaf";
    case ForestError::MISSING_LEAF: return "missing leaf";
    case ForestError::DUPLICATE_LEAF: return "duplicate leaf";
    case ForestError::MISSING_NODE: return "missing forest node";
    case ForestError::LEAF_COUNT_OVERFLOW: return "leaf count overflow";
    case ForestError::RECORDING: return "forest is recording topology without proofs";
    }
    return "unknown forest error";
}

std::shared_ptr<Forest::Node> Forest::NewNode(const kernel::utreexo::Hash& hash, bool leaf)
{
    auto node{std::make_shared<Node>()};
    node->id = m_next_node_id++;
    node->hash = hash;
    node->leaf = leaf;
    m_nodes.emplace(node->id, node);
    m_dirty_nodes.insert(node->id);
    return node;
}

void Forest::MarkDirty(const std::shared_ptr<Node>& node)
{
    m_dirty_nodes.insert(node->id);
}

void Forest::EraseNode(const std::shared_ptr<Node>& node)
{
    m_nodes.erase(node->id);
    m_dirty_nodes.erase(node->id);
    m_erased_nodes.insert(node->id);
}

std::optional<uint64_t> Forest::GetPosition(const std::shared_ptr<Node>& node) const
{
    std::vector<bool> right_path;
    std::shared_ptr<Node> current{node};
    while (const auto parent = current->parent.lock()) {
        right_path.push_back(parent->right.get() == current.get());
        current = parent;
    }

    const uint8_t forest_rows{TreeRows(m_stump.num_leaves)};
    size_t root_index{0};
    for (int row{forest_rows}; row >= 0; --row) {
        if (((m_stump.num_leaves >> row) & 1) == 0) continue;
        if (root_index >= m_roots.size()) return std::nullopt;
        if (m_roots[root_index].get() == current.get()) {
            uint64_t position{RootPosition(m_stump.num_leaves, row, forest_rows)};
            for (auto it{right_path.rbegin()}; it != right_path.rend(); ++it) {
                position = LeftChild(position, forest_rows) + (*it ? 1 : 0);
            }
            return position;
        }
        ++root_index;
    }
    return std::nullopt;
}

std::shared_ptr<Forest::Node> Forest::GetNode(uint64_t position) const
{
    const uint8_t forest_rows{TreeRows(m_stump.num_leaves)};
    const uint8_t target_row{DetectRow(position, forest_rows)};
    size_t root_index{0};

    for (int row{forest_rows}; row >= 0; --row) {
        if (((m_stump.num_leaves >> row) & 1) == 0) continue;
        if (root_index >= m_roots.size()) return {};
        const std::shared_ptr<Node>& root{m_roots[root_index++]};
        if (target_row > row) continue;

        uint64_t ancestor{position};
        std::vector<bool> right_path;
        for (uint8_t current_row{target_row}; current_row < row; ++current_row) {
            right_path.push_back((ancestor & 1) != 0);
            ancestor = Parent(ancestor, forest_rows);
        }
        if (ancestor != RootPosition(m_stump.num_leaves, row, forest_rows)) continue;

        std::shared_ptr<Node> node{root};
        for (auto it{right_path.rbegin()}; it != right_path.rend(); ++it) {
            node = *it ? node->right : node->left;
            if (!node) return {};
        }
        return node;
    }
    return {};
}

void Forest::DeleteNode(const std::shared_ptr<Node>& node)
{
    const std::shared_ptr<Node> parent{node->parent.lock()};
    if (!parent) {
        const auto root{std::ranges::find_if(m_roots, [&](const auto& candidate) {
            return candidate.get() == node.get();
        })};
        if (root != m_roots.end()) *root = NewNode({});
        EraseNode(node);
        return;
    }

    const std::shared_ptr<Node> sibling{
        parent->left.get() == node.get() ? parent->right : parent->left};
    const std::shared_ptr<Node> grandparent{parent->parent.lock()};
    sibling->parent = grandparent;
    MarkDirty(sibling);

    if (!grandparent) {
        const auto root{std::ranges::find_if(m_roots, [&](const auto& candidate) {
            return candidate.get() == parent.get();
        })};
        if (root != m_roots.end()) *root = sibling;
        EraseNode(node);
        EraseNode(parent);
        return;
    }

    if (grandparent->left.get() == parent.get()) {
        grandparent->left = sibling;
    } else {
        grandparent->right = sibling;
    }
    for (std::shared_ptr<Node> current{grandparent}; current; current = current->parent.lock()) {
        current->hash = kernel::utreexo::ParentHash(current->left->hash, current->right->hash);
        MarkDirty(current);
    }
    EraseNode(node);
    EraseNode(parent);
}

void Forest::AddLeaf(const kernel::utreexo::Hash& hash)
{
    auto node{NewNode(hash, /*leaf=*/true)};
    m_leaves.emplace(hash, node);
    m_dirty_leaves.insert(hash);

    uint64_t leaves{m_stump.num_leaves};
    while ((leaves & 1) != 0) {
        std::shared_ptr<Node> root{m_roots.back()};
        m_roots.pop_back();
        if (IsEmpty(root->hash)) {
            EraseNode(root);
            leaves >>= 1;
            continue;
        }

        auto parent{NewNode(kernel::utreexo::ParentHash(root->hash, node->hash))};
        parent->left = root;
        parent->right = node;
        root->parent = parent;
        node->parent = parent;
        MarkDirty(root);
        MarkDirty(node);
        node = std::move(parent);
        leaves >>= 1;
    }
    m_roots.push_back(std::move(node));
    ++m_stump.num_leaves;
}

void Forest::RefreshRoots()
{
    m_stump.roots.clear();
    m_stump.roots.reserve(m_roots.size());
    for (const auto& root : m_roots) m_stump.roots.push_back(root->hash);
}

void Forest::Clear()
{
    m_roots.clear();
    m_leaves.clear();
    m_nodes.clear();
    m_stump = {};
    m_next_node_id = 1;
    m_dirty_nodes.clear();
    m_erased_nodes.clear();
    m_dirty_leaves.clear();
}

util::Expected<kernel::utreexo::Proof, ForestError> Forest::Prove(
    std::span<const kernel::utreexo::Hash> leaves) const
{
    kernel::utreexo::Proof proof;
    proof.targets.reserve(leaves.size());
    std::vector<uint64_t> internal_targets;
    internal_targets.reserve(leaves.size());

    std::set<kernel::utreexo::Hash> requested;
    const uint8_t forest_rows{TreeRows(m_stump.num_leaves)};
    for (const auto& hash : leaves) {
        if (IsEmpty(hash)) return util::Unexpected{ForestError::EMPTY_LEAF};
        if (!requested.insert(hash).second) return util::Unexpected{ForestError::DUPLICATE_LEAF};
        const auto leaf{m_leaves.find(hash)};
        if (leaf == m_leaves.end()) return util::Unexpected{ForestError::MISSING_LEAF};
        const auto position{GetPosition(leaf->second)};
        if (!position) return util::Unexpected{ForestError::MISSING_NODE};
        internal_targets.push_back(*position);
        proof.targets.push_back(Translate(*position, forest_rows, MAX_FOREST_ROWS));
    }

    const std::vector<uint64_t> positions{
        ProofPositions(internal_targets, m_stump.num_leaves, forest_rows)};
    proof.hashes.reserve(positions.size());
    for (const uint64_t position : positions) {
        const std::shared_ptr<Node> node{GetNode(position)};
        if (!node) return util::Unexpected{ForestError::MISSING_NODE};
        proof.hashes.push_back(node->hash);
    }
    return proof;
}

util::Expected<void, ForestError> Forest::Modify(
    std::span<const kernel::utreexo::Hash> deletions,
    std::span<const kernel::utreexo::Hash> additions)
{
    if (additions.size() > kernel::utreexo::MAX_NUM_LEAVES - m_stump.num_leaves) {
        return util::Unexpected{ForestError::LEAF_COUNT_OVERFLOW};
    }

    std::set<kernel::utreexo::Hash> deleted;
    std::vector<std::pair<uint64_t, std::shared_ptr<Node>>> deletion_nodes;
    deletion_nodes.reserve(deletions.size());
    for (const auto& hash : deletions) {
        if (IsEmpty(hash)) return util::Unexpected{ForestError::EMPTY_LEAF};
        if (!deleted.insert(hash).second) return util::Unexpected{ForestError::DUPLICATE_LEAF};
        const auto leaf{m_leaves.find(hash)};
        if (leaf == m_leaves.end()) return util::Unexpected{ForestError::MISSING_LEAF};
        const auto position{GetPosition(leaf->second)};
        if (!position) return util::Unexpected{ForestError::MISSING_NODE};
        deletion_nodes.emplace_back(*position, leaf->second);
    }

    std::set<kernel::utreexo::Hash> added;
    for (const auto& hash : additions) {
        if (IsEmpty(hash)) return util::Unexpected{ForestError::EMPTY_LEAF};
        if (!added.insert(hash).second) return util::Unexpected{ForestError::DUPLICATE_LEAF};
        if (m_leaves.contains(hash) && !deleted.contains(hash)) {
            return util::Unexpected{ForestError::DUPLICATE_LEAF};
        }
    }

    std::sort(deletion_nodes.begin(), deletion_nodes.end(), [](const auto& a, const auto& b) {
        return a.first < b.first;
    });
    for (const auto& [position, node] : deletion_nodes) {
        (void)position;
        m_leaves.erase(node->hash);
        m_dirty_leaves.insert(node->hash);
        DeleteNode(node);
    }
    for (const auto& hash : additions) AddLeaf(hash);

    RefreshRoots();
    return {};
}

} // namespace node::utreexo
