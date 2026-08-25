// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <kernel/utreexo/stump.h>

#include <crypto/common.h>
#include <kernel/utreexo/hash.h>

#include <algorithm>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <utility>
#include <vector>

namespace kernel::utreexo {
namespace {

constexpr uint8_t MAX_FOREST_ROWS{63};

struct Node {
    uint64_t position;
    Hash before;
    Hash after;
};

struct Reader {
    std::span<const unsigned char> data;
    size_t offset{0};

    bool ReadU64(uint64_t& value)
    {
        if (data.size() - offset < sizeof(value)) return false;
        value = ReadLE64(data.data() + offset);
        offset += sizeof(value);
        return true;
    }

    bool ReadHash(Hash& hash)
    {
        if (data.size() - offset < hash.size()) return false;
        std::copy_n(data.begin() + offset, hash.size(), hash.begin());
        offset += hash.size();
        return true;
    }
};

void AppendU64(std::vector<unsigned char>& output, uint64_t value)
{
    const size_t offset{output.size()};
    output.resize(offset + sizeof(value));
    WriteLE64(output.data() + offset, value);
}

bool IsEmpty(const Hash& hash)
{
    return std::ranges::all_of(hash, [](unsigned char byte) { return byte == 0; });
}

Hash Combine(const Hash& left, const Hash& right)
{
    if (IsEmpty(left)) return right;
    if (IsEmpty(right)) return left;
    return ParentHash(left, right);
}

uint8_t TreeRows(uint64_t num_leaves)
{
    return num_leaves == 0 ? 0 : std::bit_width(num_leaves - 1);
}

std::optional<uint8_t> DetectRow(uint64_t position, uint8_t forest_rows)
{
    uint8_t row{0};
    uint64_t marker{uint64_t{1} << forest_rows};
    while (row <= forest_rows && (position & marker) != 0) {
        ++row;
        marker >>= 1;
    }
    if (row > forest_rows) return std::nullopt;
    return row;
}

uint64_t StartPositionAtRow(uint8_t row, uint8_t forest_rows)
{
    const unsigned __int128 width{static_cast<unsigned __int128>(2) << forest_rows};
    return static_cast<uint64_t>(width - (static_cast<unsigned __int128>(2) << (forest_rows - row)));
}

uint64_t TranslatePosition(uint64_t position, uint8_t from_rows, uint8_t to_rows)
{
    const auto row{DetectRow(position, from_rows)};
    if (!row || *row == 0 || from_rows == to_rows) return position;
    return position - StartPositionAtRow(*row, from_rows) +
        StartPositionAtRow(*row, to_rows);
}

uint64_t PositionMask(uint8_t forest_rows)
{
    const unsigned __int128 width{static_cast<unsigned __int128>(2) << forest_rows};
    return static_cast<uint64_t>(width - 1);
}

uint64_t Parent(uint64_t position, uint8_t forest_rows)
{
    return (position >> 1) | (uint64_t{1} << forest_rows);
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
    const auto row{DetectRow(position, forest_rows)};
    return row && ((num_leaves >> *row) & 1) == 1 &&
        RootPosition(num_leaves, *row, forest_rows) == position;
}

bool PositionExists(uint64_t position, uint64_t num_leaves, uint8_t forest_rows)
{
    if (position < num_leaves) return true;
    const uint64_t marker{uint64_t{1} << forest_rows};
    const uint64_t mask{PositionMask(forest_rows)};
    if (position >= mask) return false;
    while ((position & marker) != 0) position = ((position << 1) & mask) | 1;
    return position < num_leaves;
}

std::optional<uint64_t> NormalizeTarget(uint64_t target, uint64_t num_leaves, uint8_t forest_rows)
{
    const auto fixed_row{DetectRow(target, MAX_FOREST_ROWS)};
    if (fixed_row && *fixed_row <= forest_rows) {
        const uint64_t fixed_start{StartPositionAtRow(*fixed_row, MAX_FOREST_ROWS)};
        const uint64_t offset{target - fixed_start};
        const uint64_t translated{StartPositionAtRow(*fixed_row, forest_rows) + offset};
        if (PositionExists(translated, num_leaves, forest_rows)) return translated;
    }

    // The draft specification and older test vectors use dynamic positions directly.
    if (PositionExists(target, num_leaves, forest_rows)) return target;
    return std::nullopt;
}

std::vector<uint64_t> DynamicProofPositions(
    std::vector<uint64_t> targets, uint64_t num_leaves, uint8_t forest_rows)
{
    std::sort(targets.begin(), targets.end());
    std::vector<uint64_t> proof_positions;
    proof_positions.reserve(targets.size() * (forest_rows + 1));

    for (uint8_t row{0}; row <= forest_rows; ++row) {
        for (size_t i{0}; i < targets.size(); ++i) {
            const uint64_t target{targets[i]};
            const auto target_row{DetectRow(target, forest_rows)};
            if (!target_row || *target_row != row || IsRootPosition(target, num_leaves, forest_rows)) continue;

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

std::optional<Node> NextNode(
    const std::vector<Node>& computed,
    const std::vector<Node>& provided,
    size_t& computed_index,
    size_t& provided_index)
{
    if (computed_index == computed.size() && provided_index == provided.size()) return std::nullopt;
    if (computed_index == computed.size()) return provided[provided_index++];
    if (provided_index == provided.size()) return computed[computed_index++];
    if (computed[computed_index].position < provided[provided_index].position) {
        return computed[computed_index++];
    }
    return provided[provided_index++];
}

util::Expected<std::vector<Node>, Error> CalculateRoots(
    const Stump& stump,
    std::span<const Hash> deletions,
    const Proof& proof,
    bool modify)
{
    if (proof.targets.size() > MAX_PROOF_TARGETS) return util::Unexpected{Error::TOO_MANY_TARGETS};
    if (proof.hashes.size() > MAX_PROOF_HASHES) return util::Unexpected{Error::TOO_MANY_PROOF_HASHES};
    if (proof.targets.size() != deletions.size()) return util::Unexpected{Error::TARGET_COUNT_MISMATCH};

    const uint8_t forest_rows{TreeRows(stump.num_leaves)};
    std::vector<Node> provided;
    provided.reserve(proof.targets.size() + proof.hashes.size());
    std::vector<uint64_t> normalized_targets;
    normalized_targets.reserve(proof.targets.size());

    for (size_t i{0}; i < proof.targets.size(); ++i) {
        if (IsEmpty(deletions[i])) return util::Unexpected{Error::EMPTY_LEAF};
        const auto target{NormalizeTarget(proof.targets[i], stump.num_leaves, forest_rows)};
        if (!target) return util::Unexpected{Error::INVALID_TARGET};
        normalized_targets.push_back(*target);
        provided.push_back(Node{*target, deletions[i], modify ? Hash{} : deletions[i]});
    }

    std::vector<uint64_t> sorted_targets{normalized_targets};
    std::sort(sorted_targets.begin(), sorted_targets.end());
    if (std::adjacent_find(sorted_targets.begin(), sorted_targets.end()) != sorted_targets.end()) {
        return util::Unexpected{Error::DUPLICATE_TARGET};
    }

    const std::vector<uint64_t> proof_positions{
        DynamicProofPositions(sorted_targets, stump.num_leaves, forest_rows)};
    if (proof_positions.size() != proof.hashes.size()) {
        return util::Unexpected{Error::PROOF_HASH_COUNT_MISMATCH};
    }
    for (size_t i{0}; i < proof.hashes.size(); ++i) {
        provided.push_back(Node{proof_positions[i], proof.hashes[i], proof.hashes[i]});
    }
    std::sort(provided.begin(), provided.end(), [](const Node& a, const Node& b) { return a.position < b.position; });
    if (std::adjacent_find(provided.begin(), provided.end(), [](const Node& a, const Node& b) {
            return a.position == b.position;
        }) != provided.end()) {
        return util::Unexpected{Error::DUPLICATE_TARGET};
    }

    std::vector<Node> computed;
    computed.reserve(provided.size() * 2);
    std::vector<Node> roots;
    roots.reserve(stump.roots.size());
    size_t computed_index{0};
    size_t provided_index{0};
    while (auto node = NextNode(computed, provided, computed_index, provided_index)) {
        if (IsRootPosition(node->position, stump.num_leaves, forest_rows)) {
            roots.push_back(*node);
            continue;
        }
        if ((node->position & 1) != 0) return util::Unexpected{Error::MISSING_SIBLING};

        const auto sibling{NextNode(computed, provided, computed_index, provided_index)};
        if (!sibling || sibling->position != (node->position | 1)) {
            return util::Unexpected{Error::MISSING_SIBLING};
        }
        computed.push_back(Node{
            Parent(node->position, forest_rows),
            Combine(node->before, sibling->before),
            Combine(node->after, sibling->after),
        });
    }
    return roots;
}

util::Expected<std::vector<Hash>, Error> ApplyDeletions(
    const Stump& stump,
    std::span<const Hash> deletions,
    const Proof& proof)
{
    auto candidates{CalculateRoots(stump, deletions, proof, /*modify=*/true)};
    if (!candidates) return util::Unexpected{candidates.error()};

    std::vector<Hash> roots{stump.roots};
    const uint8_t forest_rows{TreeRows(stump.num_leaves)};
    std::vector<uint64_t> root_positions;
    root_positions.reserve(stump.roots.size());
    for (int row{forest_rows}; row >= 0; --row) {
        if (((stump.num_leaves >> row) & 1) != 0) {
            root_positions.push_back(RootPosition(stump.num_leaves, row, forest_rows));
        }
    }

    for (const Node& candidate : *candidates) {
        const auto position{std::find(root_positions.begin(), root_positions.end(), candidate.position)};
        if (position == root_positions.end()) return util::Unexpected{Error::ROOT_MISMATCH};
        const size_t index{static_cast<size_t>(position - root_positions.begin())};
        if (stump.roots[index] != candidate.before) return util::Unexpected{Error::ROOT_MISMATCH};
        roots[index] = candidate.after;
    }
    return roots;
}

util::Expected<void, Error> AddLeaves(Stump& stump, std::span<const Hash> additions)
{
    if (additions.size() > MAX_NUM_LEAVES - stump.num_leaves) {
        return util::Unexpected{Error::LEAF_COUNT_OVERFLOW};
    }
    for (const Hash& addition : additions) {
        if (IsEmpty(addition)) return util::Unexpected{Error::EMPTY_LEAF};
        Hash root{addition};
        for (uint8_t row{0}; ((stump.num_leaves >> row) & 1) != 0; ++row) {
            if (stump.roots.empty()) return util::Unexpected{Error::INVALID_STUMP};
            root = Combine(stump.roots.back(), root);
            stump.roots.pop_back();
        }
        stump.roots.push_back(root);
        ++stump.num_leaves;
    }
    return {};
}

} // namespace

util::Expected<std::vector<uint64_t>, Error> GetProofPositions(
    std::span<const uint64_t> targets, uint64_t num_leaves)
{
    if (num_leaves > MAX_NUM_LEAVES) return util::Unexpected{Error::LEAF_COUNT_OVERFLOW};
    if (targets.size() > MAX_PROOF_TARGETS) return util::Unexpected{Error::TOO_MANY_TARGETS};

    const uint8_t forest_rows{TreeRows(num_leaves)};
    std::vector<uint64_t> normalized;
    normalized.reserve(targets.size());
    for (const uint64_t target : targets) {
        const auto position{NormalizeTarget(target, num_leaves, forest_rows)};
        if (!position) return util::Unexpected{Error::INVALID_TARGET};
        normalized.push_back(*position);
    }
    std::sort(normalized.begin(), normalized.end());
    if (std::adjacent_find(normalized.begin(), normalized.end()) != normalized.end()) {
        return util::Unexpected{Error::DUPLICATE_TARGET};
    }

    std::vector<uint64_t> positions{
        DynamicProofPositions(std::move(normalized), num_leaves, forest_rows)};
    for (uint64_t& position : positions) {
        position = TranslatePosition(position, forest_rows, MAX_FOREST_ROWS);
    }
    return positions;
}

util::Expected<void, Error> Stump::Validate() const
{
    if (num_leaves > MAX_NUM_LEAVES) return util::Unexpected{Error::LEAF_COUNT_OVERFLOW};
    if (roots.size() > MAX_STUMP_ROOTS) return util::Unexpected{Error::TOO_MANY_ROOTS};
    if (roots.size() != static_cast<size_t>(std::popcount(num_leaves))) {
        return util::Unexpected{Error::INVALID_STUMP};
    }
    return {};
}

util::Expected<void, Error> Stump::Verify(std::span<const Hash> deletions, const Proof& proof) const
{
    if (const auto valid{Validate()}; !valid) return util::Unexpected{valid.error()};
    const auto roots{ApplyDeletions(*this, deletions, proof)};
    if (!roots) return util::Unexpected{roots.error()};
    return {};
}

util::Expected<Stump, Error> Stump::Update(
    std::span<const Hash> deletions,
    std::span<const Hash> additions,
    const Proof& proof) const
{
    if (const auto valid{Validate()}; !valid) return util::Unexpected{valid.error()};
    auto roots{ApplyDeletions(*this, deletions, proof)};
    if (!roots) return util::Unexpected{roots.error()};

    Stump updated{.num_leaves = num_leaves, .roots = std::move(*roots)};
    if (const auto added{AddLeaves(updated, additions)}; !added) return util::Unexpected{added.error()};
    return updated;
}

util::Expected<std::vector<unsigned char>, Error> Stump::Serialize() const
{
    if (const auto valid{Validate()}; !valid) return util::Unexpected{valid.error()};
    std::vector<unsigned char> output;
    output.reserve(16 + roots.size() * Hash{}.size());
    AppendU64(output, num_leaves);
    AppendU64(output, roots.size());
    for (const Hash& root : roots) output.insert(output.end(), root.begin(), root.end());
    return output;
}

util::Expected<Hash, Error> Stump::StateDigest() const
{
    const auto serialized{Serialize()};
    if (!serialized) return util::Unexpected{serialized.error()};
    return TaggedHash("UtreexoStateV1", *serialized);
}

util::Expected<Stump, Error> Stump::Deserialize(std::span<const unsigned char> data)
{
    Reader reader{data};
    Stump stump;
    uint64_t root_count;
    if (!reader.ReadU64(stump.num_leaves) || !reader.ReadU64(root_count)) {
        return util::Unexpected{Error::TRUNCATED};
    }
    if (root_count > MAX_STUMP_ROOTS) return util::Unexpected{Error::TOO_MANY_ROOTS};
    stump.roots.resize(root_count);
    for (Hash& root : stump.roots) {
        if (!reader.ReadHash(root)) return util::Unexpected{Error::TRUNCATED};
    }
    if (reader.offset != data.size()) return util::Unexpected{Error::TRAILING_DATA};
    if (const auto valid{stump.Validate()}; !valid) return util::Unexpected{valid.error()};
    return stump;
}

} // namespace kernel::utreexo
