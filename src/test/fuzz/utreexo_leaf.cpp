// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <kernel/utreexo/hash.h>
#include <kernel/utreexo/leaf.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <serialize.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <uint256.h>

#include <cassert>
#include <cstdint>
#include <limits>
#include <span>
#include <vector>

FUZZ_TARGET(utreexo_leaf)
{
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    const std::vector<unsigned char> block_bytes{ConsumeFixedLengthByteVector(provider, uint256::size())};
    const std::vector<unsigned char> txid_bytes{ConsumeFixedLengthByteVector(provider, uint256::size())};
    const std::vector<unsigned char> script_bytes{ConsumeRandomLengthByteVector(provider, MAX_SCRIPT_SIZE + 1)};

    const kernel::utreexo::LeafData leaf{
        .block_hash = uint256{std::span{block_bytes}},
        .outpoint = COutPoint{
            Txid::FromUint256(uint256{std::span{txid_bytes}}),
            provider.ConsumeIntegral<uint32_t>(),
        },
        .height = provider.ConsumeIntegralInRange<uint32_t>(0, std::numeric_limits<uint32_t>::max() >> 1),
        .is_coinbase = provider.ConsumeBool(),
        .amount = provider.ConsumeIntegral<uint64_t>(),
        .script_pub_key = CScript{script_bytes.begin(), script_bytes.end()},
    };

    const std::vector<unsigned char> serialized{kernel::utreexo::SerializeLeaf(leaf)};
    assert(serialized.size() == 80 + GetSizeOfCompactSize(script_bytes.size()) + script_bytes.size());
    assert(kernel::utreexo::HashLeaf(leaf) == kernel::utreexo::TaggedHash("UtreexoV1", serialized));
    assert(kernel::utreexo::IsUnspendable(leaf.script_pub_key) == leaf.script_pub_key.IsUnspendable());
}
