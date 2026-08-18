// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit-license.php.

#include <node/utreexo/forest.h>

#include <kernel/utreexo/hash.h>
#include <kernel/utreexo/stump.h>

#include <algorithm>
#include <bit>
#include <cstdint>
#include <set>
#include <span>
#include <string_view>

namespace node::utreexo {
namespace {

constexpr uint8_t FOREST_ROWS{63};

bool IsEmpty(const kernel::utreexo::Hash& hash)
{
    return std::ranges::all_of(hash, [](unsigned char byte) { return byte == 0; });
}

kernel::utreexo::Hash Combine(const kernel::utreexo::Hash& left, const kernel::utreexo::Hash& right)
{
    if (IsEmpty(left)) return right;
    if (IsEmpty(right)) return left;
    return kernel::utreexo::ParentHash(left, right);
}

uint64_t PositionMask()
{
    const unsigned __int128 width{static_cast<unsigned __int128>(2) << FOREST_ROWS};
    return static_cast<uint64_t>(width - 1);
}

uint8_t DetectRow(uint64_t position)
{
    uint8_t row{0};
    uint64_t marker{uint64_t{1} << FOREST_ROWS};
    while ((position & marker) != 0) {
        ++row;
        marker >>= 1;
    }
    return row;
}

uint64_t Parent(uint64_t position)
{
    return (position >> 1) | (uint64_t{1} << FOREST_ROWS);
}

uint64_t RootPosition(uint64_t num_leaves, uint8_t row)
{
    const unsigned __int128 mask{PositionMask()};
    const unsigned __int128 before{static_cast<unsigned __int128>(num_leaves) & (mask << (row + 1))};
    const unsigned __int128 shifted{(before >> row) | (mask << (FOREST_ROWS + 1 - row))};
    return static_cast<uint64_t>(shifted & mask);
}

bool IsRootPosition(uint64_t position, uint64_t num_leaves)
{
    const uint8_t row{DetectRow(position)};
    return ((num_leaves >> row) & 1) != 0 && RootPosition(num_leaves, row) == position;
}

} // namespace

std::string_view ForestErrorString(ForestError error)
{
    switch (error) {
    case ForestError::EMPTY_LEAF: return "empty leaf";
    case ForestError::MISSING_LEAF: return "missing leaf";
    case ForestError::DUPLICATE_LEAF: return "duplicate leaf";
    case ForestError::LEAF_COUNT_OVERFLOW: return "leaf count overflow";
    }
    return "unknown forest error";
}

kernel::utreexo::Hash Forest::GetNode(uint64_t position) const
{
    const auto it{m_nodes.find(position)};
    return it == m_nodes.end() ? kernel::utreexo::Hash{} : it->second;
}

void Forest::SetNode(uint64_t position, const kernel::utreexo::Hash& hash)
{
    if (IsEmpty(hash)) {
        m_nodes.erase(position);
    } else {
        m_nodes.insert_or_assign(position, hash);
    }
}

void Forest::RefreshRoots()
{
    m_stump.roots.clear();
    m_stump.roots.reserve(std::popcount(m_stump.num_leaves));
    for (int row{FOREST_ROWS}; row >= 0; --row) {
        if (((m_stump.num_leaves >> row) & 1) != 0) {
            m_stump.roots.push_back(GetNode(RootPosition(m_stump.num_leaves, row)));
        }
    }
}

void Forest::Clear()
{
    m_nodes.clear();
    m_positions.clear();
    m_stump = {};
}

util::Expected<void, ForestError> Forest::Modify(
    std::span<const kernel::utreexo::Hash> deletions,
    std::span<const kernel::utreexo::Hash> additions)
{
    if (additions.size() > kernel::utreexo::MAX_NUM_LEAVES - m_stump.num_leaves) {
        return util::Unexpected{ForestError::LEAF_COUNT_OVERFLOW};
    }

    std::set<kernel::utreexo::Hash> deleted;
    for (const auto& hash : deletions) {
        if (IsEmpty(hash)) return util::Unexpected{ForestError::EMPTY_LEAF};
        if (!deleted.insert(hash).second) return util::Unexpected{ForestError::DUPLICATE_LEAF};
        if (!m_positions.contains(hash)) return util::Unexpected{ForestError::MISSING_LEAF};
    }

    std::set<kernel::utreexo::Hash> added;
    for (const auto& hash : additions) {
        if (IsEmpty(hash)) return util::Unexpected{ForestError::EMPTY_LEAF};
        if (!added.insert(hash).second) return util::Unexpected{ForestError::DUPLICATE_LEAF};
        if (m_positions.contains(hash) && !deleted.contains(hash)) {
            return util::Unexpected{ForestError::DUPLICATE_LEAF};
        }
    }

    for (const auto& hash : deletions) {
        uint64_t position{m_positions.at(hash)};
        m_positions.erase(hash);
        SetNode(position, {});

        while (!IsRootPosition(position, m_stump.num_leaves)) {
            const uint64_t sibling{position ^ 1};
            const uint64_t left{position & 1 ? sibling : position};
            const uint64_t right{position & 1 ? position : sibling};
            position = Parent(position);
            SetNode(position, Combine(GetNode(left), GetNode(right)));
        }
    }

    for (const auto& hash : additions) {
        const uint64_t leaf_position{m_stump.num_leaves};
        m_positions.emplace(hash, leaf_position);
        SetNode(leaf_position, hash);

        uint64_t position{leaf_position};
        for (uint8_t row{0}; ((m_stump.num_leaves >> row) & 1) != 0; ++row) {
            const uint64_t sibling{position ^ 1};
            const uint64_t left{position & 1 ? sibling : position};
            const uint64_t right{position & 1 ? position : sibling};
            position = Parent(position);
            SetNode(position, Combine(GetNode(left), GetNode(right)));
        }
        ++m_stump.num_leaves;
    }

    RefreshRoots();
    return {};
}

} // namespace node::utreexo
