// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit-license.php.

#include <kernel/utreexo/checkpoint.h>

#include <kernel/utreexo/hash.h>
#include <kernel/utreexo/stump.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <util/strencodings.h>

#include <algorithm>
#include <cassert>
#include <initializer_list>
#include <optional>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace kernel::utreexo {
namespace {

constexpr std::string_view DEFAULT_SIGNET_CHALLENGE{
    "512103ad5e0edad18cb1f0fc0d28a3d4f1f3e445640337489abb10404f2d1e086be430210359ef5021964fe22d6f8e05b2463c9540ce96883fe3b278760f048f5189f2e6c452ae"};

Hash ParseAccumulatorHash(std::string_view hex)
{
    const auto bytes{TryParseHex<unsigned char>(hex)};
    if (!bytes || bytes->size() != Hash{}.size()) {
        throw std::invalid_argument{"invalid hardcoded Utreexo checkpoint hash"};
    }
    Hash hash;
    std::copy(bytes->begin(), bytes->end(), hash.begin());
    return hash;
}

std::vector<Hash> ParseRoots(std::initializer_list<std::string_view> roots)
{
    std::vector<Hash> result;
    result.reserve(roots.size());
    for (const auto root : roots) result.push_back(ParseAccumulatorHash(root));
    return result;
}

Checkpoint MainnetCheckpoint()
{
    return Checkpoint{
        .height = 939969,
        .block_hash = uint256{"000000000000000000009d36aae180d04aeac872adb14e22f65c8b6647a8bf79"},
        .stump = Stump{
            .num_leaves = 3066490760,
            .roots = ParseRoots({
                "08daaf0c6bc41531885cfcfdeb89c34bd4d06ab4b105cf0e81bd74ab082693f5",
                "8d4166d0303d41f7023cd35b95b24455b99b2f4a2728083bba3d172727900bed",
                "08d95bc9b7bc0bc07c9f626322c0092bd16c198fcb96d290fe1a191e9719b4c9",
                "e663da82fd6523124b4ae5b52d1790460cfdd16ae7733fb5ef7d9d0e8911f516",
                "87a9dd5e49e99b29c394622207a27f0c2ba51a8325eedccc8f604b07b3dafe23",
                "174bed42eb80a6e5adec1e97f7fc8e736e96d99d0f4d6cdcfed0343281934aa3",
                "16a4b567f72e39d928b8fc84afc50e035bba5639c5bdaa01b53ddb806190f96a",
                "d1a2df40385aa7c5ac3b9fc9f1ebd4fa9c2d007842fa70e3f60a434762ae8855",
                "cf985706bc58a2fb89edc2f28b7c4bf04af440c0534da01b27a2a7eea5f98391",
                "6d3c3406b7b99e476a754f3d04a1bec2442b2699c8b7d317ee0aca877b59a74f",
                "f166e22db463c0c1ec2c374d6ddff56699ae27d52443622154a4f6f29b2d6bac",
                "11270cc9d63da0cf47b2a75e8948576fecc9f6405981f7306c2b58b0fcb37ef6",
                "fc9bcdcf61bf2ee5480326d24a460ef520f4b02d1cec8a309784795ddcc4bcd9",
                "c97717ab33820c8efe9d464ff48a1d593e06e4c99135686ae96cc7328a290a79",
                "5b3c899b033b43989ed57db0854e2deb084de27fcf8596e9c60738ccd08d16c1",
                "745b78a30e984590b7ceb3a433adb363862cf84b747cb55e500eb25164b5f71f",
                "d338cb3e81a902b4e0301f69ac9443f7a9bb423446bbac41306c7e839bae4866",
                "d3078b9c3bb20af622559fc2837d339210cd4e1e13ebdb66d19ca70e83e91a00",
            }),
        },
    };
}

Checkpoint SignetCheckpoint()
{
    return Checkpoint{
        .height = 296870,
        .block_hash = uint256{"000000068d38e9cfa53268a08b32dab55118a58e5212729b016ee3c9c66387a6"},
        .stump = Stump{
            .num_leaves = 126113034,
            .roots = ParseRoots({
                "2f50b3b1ed71ab671b8f9e90dcd1a73aba00ee9e8441f34c388efe224956257c",
                "cfbc9f1139665175ffdf6f949ec8e82956172e128ca4c1fca228ef5b6816c196",
                "31bcb14a70b18a8c22a4144e270dcdae8795cda26e938ed9c676dbba4443b8ad",
                "cb90b5ad4df6ff872f315575a8dda593f6d1382349f6f2e41e315f7ceb8a084f",
                "ca0db15d9e59ae69691e82b3e9b2fb65b7b932275cd86795337a066fb1f371a7",
                "d802536c657b0b52e34929ebf26033f0354d1ac65f2186f34e967fafa5b0c3fd",
                "fe157607ceec8e0f46d401f0f1a0d3421bfe40abaef708d9694246e512be27da",
                "87a75c823e13bb8d0111c238a0a9b5d8d89ba79395f7970418d9981ad5b0ffc3",
                "4670816e7c71a989e2d4da8dd491a045681536276e386913dca98c7f6fbe5156",
                "ed1e927d905d01616e066492d1f4a014151b74801299a596918d103c438e2551",
                "5c8e0755507f65c79972aaadf49a86f3c5f02a75d855a6a3380707830cc20ae2",
            }),
        },
    };
}

} // namespace

std::optional<Checkpoint> GetCompatibilityCheckpoint(
    ChainType chain_type, std::span<const unsigned char> signet_challenge)
{
    switch (chain_type) {
    case ChainType::MAIN: return MainnetCheckpoint();
    case ChainType::SIGNET:
        if (HexStr(signet_challenge) == DEFAULT_SIGNET_CHALLENGE) return SignetCheckpoint();
        return std::nullopt;
    case ChainType::TESTNET:
    case ChainType::TESTNET4:
    case ChainType::REGTEST: return std::nullopt;
    }
    assert(false);
    return std::nullopt;
}

} // namespace kernel::utreexo
