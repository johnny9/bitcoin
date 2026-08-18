// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit-license.php.

#include <node/utreexo/block_delta.h>

#include <coins.h>
#include <kernel/utreexo/leaf.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <undo.h>
#include <validation.h>

#include <cstddef>
#include <cstdint>
#include <set>
#include <string_view>

namespace node::utreexo {

std::string_view BlockDeltaErrorString(BlockDeltaError error)
{
    switch (error) {
    case BlockDeltaError::MALFORMED_BLOCK: return "malformed block";
    case BlockDeltaError::MALFORMED_UNDO: return "malformed undo data";
    case BlockDeltaError::MISSING_BLOCK_HASH: return "missing creating block hash";
    case BlockDeltaError::INVALID_COIN: return "invalid undo coin";
    }
    return "unknown block delta error";
}

util::Expected<BlockDelta, BlockDeltaError> ComputeBlockDelta(
    const CBlock& block,
    const CBlockUndo& undo,
    int height,
    const uint256& block_hash,
    const BlockHashAtHeight& block_hash_at_height)
{
    BlockDelta delta;

    // Bitcoin's genesis coinbase is deliberately absent from the UTXO set.
    if (height == 0) return delta;
    if (height < 0 || block.vtx.empty() || !block.vtx.front()->IsCoinBase()) {
        return util::Unexpected{BlockDeltaError::MALFORMED_BLOCK};
    }
    if (undo.vtxundo.size() != block.vtx.size() - 1) {
        return util::Unexpected{BlockDeltaError::MALFORMED_UNDO};
    }

    std::set<COutPoint> created;
    for (const auto& tx : block.vtx) {
        const Txid txid{tx->GetHash()};
        for (uint32_t output_index{0}; output_index < tx->vout.size(); ++output_index) {
            created.emplace(txid, output_index);
        }
    }

    std::set<COutPoint> same_block_spends;
    for (size_t tx_index{1}; tx_index < block.vtx.size(); ++tx_index) {
        if (block.vtx[tx_index]->IsCoinBase()) {
            return util::Unexpected{BlockDeltaError::MALFORMED_BLOCK};
        }
        for (const CTxIn& input : block.vtx[tx_index]->vin) {
            if (created.contains(input.prevout)) same_block_spends.insert(input.prevout);
        }
    }

    for (size_t tx_index{1}; tx_index < block.vtx.size(); ++tx_index) {
        const CTransaction& tx{*block.vtx[tx_index]};
        const CTxUndo& tx_undo{undo.vtxundo[tx_index - 1]};
        if (tx_undo.vprevout.size() != tx.vin.size()) {
            return util::Unexpected{BlockDeltaError::MALFORMED_UNDO};
        }

        for (size_t input_index{0}; input_index < tx.vin.size(); ++input_index) {
            const COutPoint& outpoint{tx.vin[input_index].prevout};
            if (same_block_spends.contains(outpoint)) continue;

            const Coin& coin{tx_undo.vprevout[input_index]};
            if (coin.IsSpent() || coin.out.nValue < 0) {
                return util::Unexpected{BlockDeltaError::INVALID_COIN};
            }
            const auto creating_block_hash{block_hash_at_height(coin.nHeight)};
            if (!creating_block_hash) {
                return util::Unexpected{BlockDeltaError::MISSING_BLOCK_HASH};
            }
            delta.deletions.push_back(kernel::utreexo::LeafData{
                .block_hash = *creating_block_hash,
                .outpoint = outpoint,
                .height = coin.nHeight,
                .is_coinbase = coin.IsCoinBase(),
                .amount = static_cast<uint64_t>(coin.out.nValue),
                .script_pub_key = coin.out.scriptPubKey,
            });
        }
    }

    for (const auto& tx : block.vtx) {
        const bool is_coinbase{tx->IsCoinBase()};
        if (is_coinbase && IsBIP30Unspendable(block_hash, height)) continue;

        const Txid txid{tx->GetHash()};
        for (uint32_t output_index{0}; output_index < tx->vout.size(); ++output_index) {
            const CTxOut& output{tx->vout[output_index]};
            const COutPoint outpoint{txid, output_index};
            if (same_block_spends.contains(outpoint) || kernel::utreexo::IsUnspendable(output.scriptPubKey)) {
                continue;
            }
            if (output.nValue < 0) return util::Unexpected{BlockDeltaError::INVALID_COIN};

            delta.additions.push_back(kernel::utreexo::LeafData{
                .block_hash = block_hash,
                .outpoint = outpoint,
                .height = static_cast<uint32_t>(height),
                .is_coinbase = is_coinbase,
                .amount = static_cast<uint64_t>(output.nValue),
                .script_pub_key = output.scriptPubKey,
            });
        }
    }

    return delta;
}

} // namespace node::utreexo
