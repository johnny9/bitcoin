// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit-license.php.

#ifndef BITCOIN_NODE_UTREEXO_WIRE_H
#define BITCOIN_NODE_UTREEXO_WIRE_H

#include <kernel/utreexo/hash.h>
#include <kernel/utreexo/leaf.h>
#include <kernel/utreexo/proof.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <serialize.h>
#include <uint256.h>
#include <util/expected.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <ios>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

namespace node::utreexo {

inline constexpr size_t MAX_INPUTS_PER_BLOCK{24'386};
inline constexpr size_t MAX_TREE_DEPTH{64};
inline constexpr size_t MAX_PROOF_HASHES{MAX_INPUTS_PER_BLOCK * MAX_TREE_DEPTH};
inline constexpr size_t MAX_PROOF_BITMAP_BYTES{(MAX_PROOF_HASHES + 7) / 8};
inline constexpr size_t MAX_LEAF_BITMAP_BYTES{(MAX_INPUTS_PER_BLOCK + 7) / 8};
inline constexpr size_t MAX_COMPACT_LEAF_SCRIPT_SIZE{10'000};
// rust-bitcoin's transport bound used by the pinned Floresta compatibility
// profile. Utreexo responses are outbound-only in this implementation.
inline constexpr size_t MAX_PROOF_MESSAGE_SIZE{5'000'000};

/** Pack up to four fixed-row Utreexo positions into each inventory hash. */
std::vector<uint256> PackPositions(std::span<const uint64_t> positions);

/** Decode canonical position inventory hashes, rejecting non-tail padding. */
util::Expected<std::vector<uint64_t>, std::string> UnpackPositions(
    std::span<const uint256> packed);

enum class ProofRequestMask : uint8_t {
    NONE = 0,
    TARGETS = 1U << 0,
    PROOF_HASHES = 1U << 1,
    LEAF_DATA = 1U << 2,
    ALL = (1U << 0) | (1U << 1) | (1U << 2),
};

constexpr ProofRequestMask operator|(ProofRequestMask lhs, ProofRequestMask rhs)
{
    return static_cast<ProofRequestMask>(static_cast<uint8_t>(lhs) | static_cast<uint8_t>(rhs));
}

constexpr bool HasRequest(ProofRequestMask mask, ProofRequestMask field)
{
    return (static_cast<uint8_t>(mask) & static_cast<uint8_t>(field)) != 0;
}

struct ProofRequest {
    uint256 block_hash;
    ProofRequestMask request_mask{ProofRequestMask::NONE};
    std::vector<uint8_t> proof_hash_bitmap;
    std::vector<uint8_t> leaf_bitmap;

    bool IsValid() const;
    bool RequestsAllProofHashes() const { return HasRequest(request_mask, ProofRequestMask::PROOF_HASHES); }
    bool RequestsAllLeaves() const { return HasRequest(request_mask, ProofRequestMask::LEAF_DATA); }
    bool RequestsTargets() const { return HasRequest(request_mask, ProofRequestMask::TARGETS); }
    bool RequestsProofHash(size_t index) const;
    bool RequestsLeaf(size_t index) const;

    template <typename Stream>
    void Serialize(Stream& stream) const
    {
        stream << block_hash << static_cast<uint8_t>(request_mask);
        stream << proof_hash_bitmap << leaf_bitmap;
    }

    template <typename Stream>
    void Unserialize(Stream& stream)
    {
        uint8_t mask;
        stream >> block_hash >> mask;
        request_mask = static_cast<ProofRequestMask>(mask);
        ReadBoundedBytes(stream, proof_hash_bitmap, MAX_PROOF_BITMAP_BYTES);
        ReadBoundedBytes(stream, leaf_bitmap, MAX_LEAF_BITMAP_BYTES);
        if (!IsValid()) throw std::ios_base::failure("invalid Utreexo proof request");
    }

private:
    template <typename Stream>
    static void ReadBoundedBytes(Stream& stream, std::vector<uint8_t>& output, size_t max_size)
    {
        const uint64_t size{ReadCompactSize(stream)};
        if (size > max_size) throw std::ios_base::failure("oversized Utreexo proof bitmap");
        output.resize(size);
        if (!output.empty()) {
            stream.read(std::as_writable_bytes(std::span{output}));
        }
    }
};

enum class ScriptPubKeyKind : uint8_t {
    OTHER = 0,
    PUBKEY_HASH = 1,
    WITNESS_V0_PUBKEY_HASH = 2,
    SCRIPT_HASH = 3,
    WITNESS_V0_SCRIPT_HASH = 4,
};

struct CompactLeafData {
    uint32_t header_code{0};
    uint64_t amount{0};
    ScriptPubKeyKind script_kind{ScriptPubKeyKind::OTHER};
    CScript script_pub_key;

    static CompactLeafData FromLeaf(const kernel::utreexo::LeafData& leaf);

    template <typename Stream>
    void Serialize(Stream& stream) const
    {
        stream << header_code << amount << static_cast<uint8_t>(script_kind);
        if (script_kind == ScriptPubKeyKind::OTHER) stream << script_pub_key;
    }

    template <typename Stream>
    void Unserialize(Stream& stream)
    {
        uint8_t kind;
        stream >> header_code >> amount >> kind;
        if (kind > static_cast<uint8_t>(ScriptPubKeyKind::WITNESS_V0_SCRIPT_HASH)) {
            throw std::ios_base::failure("unknown compact Utreexo script type");
        }
        script_kind = static_cast<ScriptPubKeyKind>(kind);
        script_pub_key.clear();
        if (script_kind != ScriptPubKeyKind::OTHER) return;

        const uint64_t size{ReadCompactSize(stream)};
        if (size > MAX_COMPACT_LEAF_SCRIPT_SIZE) {
            throw std::ios_base::failure("oversized compact Utreexo script");
        }
        script_pub_key.resize(size);
        if (!script_pub_key.empty()) {
            stream.read(std::as_writable_bytes(std::span{script_pub_key}));
        }
    }
};

struct ProofMessage {
    uint256 block_hash;
    std::vector<kernel::utreexo::Hash> proof_hashes;
    std::vector<uint64_t> targets;
    std::vector<CompactLeafData> leaf_data;

    template <typename Stream>
    void Serialize(Stream& stream) const
    {
        stream << block_hash;
        WriteCompactSize(stream, proof_hashes.size());
        for (const auto& hash : proof_hashes) stream << hash;
        WriteCompactSize(stream, targets.size());
        // Targets use Bitcoin CompactSize rather than Core's database VARINT
        // formatter.
        for (const uint64_t target : targets) WriteCompactSize(stream, target);
        WriteCompactSize(stream, leaf_data.size());
        for (const auto& leaf : leaf_data) stream << leaf;
    }

    template <typename Stream>
    void Unserialize(Stream& stream)
    {
        stream >> block_hash;
        ReadBoundedVector(stream, proof_hashes, MAX_PROOF_HASHES);

        const uint64_t target_count{ReadCompactSize(stream)};
        if (target_count > MAX_INPUTS_PER_BLOCK) {
            throw std::ios_base::failure("oversized Utreexo target vector");
        }
        targets.clear();
        targets.reserve(target_count);
        for (uint64_t i{0}; i < target_count; ++i) targets.push_back(ReadCompactSize(stream));

        ReadBoundedVector(stream, leaf_data, MAX_INPUTS_PER_BLOCK);
    }

private:
    template <typename Stream, typename T>
    static void ReadBoundedVector(Stream& stream, std::vector<T>& output, size_t max_size)
    {
        const uint64_t size{ReadCompactSize(stream)};
        if (size > max_size) throw std::ios_base::failure("oversized Utreexo proof vector");
        if constexpr (requires { stream.size(); }) {
            constexpr size_t min_element_size{
                std::is_same_v<T, kernel::utreexo::Hash> ? 32 : 13};
            if (size > stream.size() / min_element_size) {
                throw std::ios_base::failure("truncated Utreexo proof vector");
            }
        }
        output.clear();
        output.reserve(size);
        for (uint64_t i{0}; i < size; ++i) {
            T value;
            stream >> value;
            output.push_back(std::move(value));
        }
    }
};

/**
 * The proof-carrying transaction format emitted by the pinned utreexod
 * producer: proof targets, proof hashes, marked witness transaction, then one
 * compact leaf for every confirmed input. No leaf-count field is present.
 */
struct TxProofMessage {
    CMutableTransaction transaction;
    kernel::utreexo::Proof proof;
    std::vector<std::optional<CompactLeafData>> inputs;

    bool IsValid() const
    {
        if (transaction.vin.size() > MAX_INPUTS_PER_BLOCK ||
            inputs.size() != transaction.vin.size() ||
            proof.targets.size() > MAX_INPUTS_PER_BLOCK ||
            proof.hashes.size() > MAX_PROOF_HASHES) {
            return false;
        }
        size_t confirmed{0};
        for (size_t index{0}; index < inputs.size(); ++index) {
            if (transaction.vin[index].prevout.n > std::numeric_limits<uint32_t>::max() >> 1) {
                return false;
            }
            confirmed += inputs[index].has_value();
        }
        return confirmed == proof.targets.size();
    }

    template <typename Stream>
    void Serialize(Stream& stream) const
    {
        if (!IsValid()) throw std::ios_base::failure("invalid Utreexo transaction proof");

        WriteCompactSize(stream, proof.targets.size());
        for (const uint64_t target : proof.targets) WriteCompactSize(stream, target);
        WriteCompactSize(stream, proof.hashes.size());
        for (const auto& hash : proof.hashes) stream << hash;

        CMutableTransaction marked{transaction};
        for (size_t index{0}; index < marked.vin.size(); ++index) {
            marked.vin[index].prevout.n <<= 1;
            if (!inputs[index]) marked.vin[index].prevout.n |= 1;
        }
        stream << TX_WITH_WITNESS(marked);
        for (const auto& input : inputs) {
            if (input) stream << *input;
        }
    }

    template <typename Stream>
    void Unserialize(Stream& stream)
    {
        const uint64_t target_count{ReadCompactSize(stream)};
        if (target_count > MAX_INPUTS_PER_BLOCK) {
            throw std::ios_base::failure("oversized Utreexo transaction target vector");
        }
        proof.targets.clear();
        proof.targets.reserve(target_count);
        for (uint64_t i{0}; i < target_count; ++i) {
            proof.targets.push_back(ReadCompactSize(stream));
        }

        const uint64_t hash_count{ReadCompactSize(stream)};
        if (hash_count > MAX_PROOF_HASHES) {
            throw std::ios_base::failure("oversized Utreexo transaction proof vector");
        }
        if constexpr (requires { stream.size(); }) {
            if (hash_count > stream.size() / kernel::utreexo::Hash{}.size()) {
                throw std::ios_base::failure("truncated Utreexo transaction proof vector");
            }
        }
        proof.hashes.clear();
        proof.hashes.reserve(hash_count);
        for (uint64_t i{0}; i < hash_count; ++i) {
            kernel::utreexo::Hash hash;
            stream >> hash;
            proof.hashes.push_back(hash);
        }

        stream >> TX_WITH_WITNESS(transaction);
        if (transaction.vin.size() > MAX_INPUTS_PER_BLOCK) {
            throw std::ios_base::failure("oversized Utreexo transaction input vector");
        }
        inputs.clear();
        inputs.reserve(transaction.vin.size());
        for (CTxIn& input : transaction.vin) {
            const bool unconfirmed{(input.prevout.n & 1) != 0};
            input.prevout.n >>= 1;
            if (unconfirmed) {
                inputs.emplace_back(std::nullopt);
            } else {
                CompactLeafData leaf;
                stream >> leaf;
                inputs.emplace_back(std::move(leaf));
            }
        }
        if (!IsValid()) throw std::ios_base::failure("invalid Utreexo transaction proof");
    }
};

} // namespace node::utreexo

#endif // BITCOIN_NODE_UTREEXO_WIRE_H
