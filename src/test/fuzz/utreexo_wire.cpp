// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit-license.php.

#include <node/utreexo/wire.h>
#include <streams.h>
#include <test/fuzz/fuzz.h>

#include <cassert>
#include <cstdint>
#include <ios>
#include <span>

FUZZ_TARGET(utreexo_wire)
{
    try {
        DataStream encoded{std::span<const uint8_t>{buffer.data(), buffer.size()}};
        node::utreexo::ProofRequest request;
        encoded >> request;

        DataStream roundtrip;
        roundtrip << request;
        node::utreexo::ProofRequest decoded;
        roundtrip >> decoded;
        assert(decoded.block_hash == request.block_hash);
        assert(decoded.request_mask == request.request_mask);
        assert(decoded.proof_hash_bitmap == request.proof_hash_bitmap);
        assert(decoded.leaf_bitmap == request.leaf_bitmap);
        assert(roundtrip.empty());
    } catch (const std::ios_base::failure&) {
    }

    try {
        DataStream encoded{std::span<const uint8_t>{buffer.data(), buffer.size()}};
        node::utreexo::ProofMessage proof;
        encoded >> proof;

        DataStream roundtrip;
        roundtrip << proof;
        node::utreexo::ProofMessage decoded;
        roundtrip >> decoded;
        assert(decoded.block_hash == proof.block_hash);
        assert(decoded.proof_hashes == proof.proof_hashes);
        assert(decoded.targets == proof.targets);
        assert(decoded.leaf_data.size() == proof.leaf_data.size());
        for (size_t index{0}; index < proof.leaf_data.size(); ++index) {
            assert(decoded.leaf_data[index].header_code == proof.leaf_data[index].header_code);
            assert(decoded.leaf_data[index].amount == proof.leaf_data[index].amount);
            assert(decoded.leaf_data[index].script_kind == proof.leaf_data[index].script_kind);
            assert(decoded.leaf_data[index].script_pub_key == proof.leaf_data[index].script_pub_key);
        }
        assert(roundtrip.empty());
    } catch (const std::ios_base::failure&) {
    }

    try {
        DataStream encoded{std::span<const uint8_t>{buffer.data(), buffer.size()}};
        node::utreexo::TxProofMessage message;
        encoded >> message;

        DataStream roundtrip;
        roundtrip << message;
        node::utreexo::TxProofMessage decoded;
        roundtrip >> decoded;
        assert(decoded.IsValid());
        assert(decoded.proof == message.proof);
        assert(CTransaction{decoded.transaction}.GetWitnessHash() ==
               CTransaction{message.transaction}.GetWitnessHash());
        assert(decoded.inputs.size() == message.inputs.size());
        for (size_t index{0}; index < message.inputs.size(); ++index) {
            assert(decoded.inputs[index].has_value() == message.inputs[index].has_value());
            if (!message.inputs[index]) continue;
            assert(decoded.inputs[index]->header_code == message.inputs[index]->header_code);
            assert(decoded.inputs[index]->amount == message.inputs[index]->amount);
            assert(decoded.inputs[index]->script_kind == message.inputs[index]->script_kind);
            assert(decoded.inputs[index]->script_pub_key == message.inputs[index]->script_pub_key);
        }
        assert(roundtrip.empty());
    } catch (const std::ios_base::failure&) {
    }
}
