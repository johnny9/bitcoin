// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit-license.php.

#include <kernel/utreexo/assume.h>

#include <crypto/common.h>
#include <kernel/utreexo/hash.h>

#include <algorithm>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <ranges>
#include <span>
#include <string_view>
#include <vector>

namespace kernel::utreexo {
namespace {

constexpr size_t MAX_PROFILE_LENGTH{64};

unsigned char NetworkId(ChainType network)
{
    switch (network) {
    case ChainType::MAIN: return 0;
    case ChainType::TESTNET: return 1;
    case ChainType::SIGNET: return 2;
    case ChainType::REGTEST: return 3;
    case ChainType::TESTNET4: return 4;
    }
    assert(false);
}

void AppendU32(std::vector<unsigned char>& output, uint32_t value)
{
    const size_t offset{output.size()};
    output.resize(offset + sizeof(value));
    WriteLE32(output.data() + offset, value);
}

template <typename T>
void AppendBytes(std::vector<unsigned char>& output, const T& value)
{
    output.insert(output.end(), value.begin(), value.end());
}

} // namespace

std::string_view AssumeStateErrorString(AssumeStateError error)
{
    switch (error) {
    case AssumeStateError::INVALID_HEIGHT: return "invalid snapshot height";
    case AssumeStateError::INVALID_GENESIS: return "invalid genesis block hash";
    case AssumeStateError::INVALID_BLOCK: return "invalid snapshot block hash";
    case AssumeStateError::INVALID_CHAINWORK: return "invalid snapshot chainwork";
    case AssumeStateError::INVALID_PROFILE: return "invalid compatibility profile";
    case AssumeStateError::INVALID_STUMP: return "invalid Utreexo Stump";
    }
    return "unknown AssumeUtreexo state error";
}

util::Expected<std::vector<unsigned char>, AssumeStateError> AssumeState::Serialize() const
{
    if (height < 0 || static_cast<uint64_t>(height) > std::numeric_limits<uint32_t>::max()) {
        return util::Unexpected{AssumeStateError::INVALID_HEIGHT};
    }
    if (genesis_block_hash.IsNull()) return util::Unexpected{AssumeStateError::INVALID_GENESIS};
    if (block_hash.IsNull()) return util::Unexpected{AssumeStateError::INVALID_BLOCK};
    if (chainwork.IsNull()) return util::Unexpected{AssumeStateError::INVALID_CHAINWORK};
    if (profile.empty() || profile.size() > MAX_PROFILE_LENGTH ||
        !std::ranges::all_of(profile, [](unsigned char ch) { return ch >= 0x21 && ch <= 0x7e; })) {
        return util::Unexpected{AssumeStateError::INVALID_PROFILE};
    }
    const auto serialized_stump{stump.Serialize()};
    if (!serialized_stump) return util::Unexpected{AssumeStateError::INVALID_STUMP};

    std::vector<unsigned char> output;
    output.reserve(4 + 1 + 1 + profile.size() + uint256::size() * 3 + 4 +
                   serialized_stump->size());
    AppendU32(output, ASSUME_STATE_VERSION);
    output.push_back(NetworkId(network));
    output.push_back(static_cast<unsigned char>(profile.size()));
    output.insert(output.end(), profile.begin(), profile.end());
    AppendBytes(output, genesis_block_hash);
    AppendU32(output, static_cast<uint32_t>(height));
    AppendBytes(output, block_hash);
    AppendBytes(output, chainwork);
    AppendBytes(output, *serialized_stump);
    return output;
}

util::Expected<Hash, AssumeStateError> AssumeState::StateId() const
{
    const auto serialized{Serialize()};
    if (!serialized) return util::Unexpected{serialized.error()};
    return TaggedHash("UtreexoAssumeStateV1", *serialized);
}

} // namespace kernel::utreexo
