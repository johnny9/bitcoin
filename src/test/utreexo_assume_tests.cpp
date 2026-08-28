// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit-license.php.

#include <kernel/utreexo/assume.h>
#include <kernel/utreexo/hash.h>
#include <kernel/utreexo/stump.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <util/strencodings.h>

#include <algorithm>
#include <cstdint>
#include <string>

#include <boost/test/unit_test.hpp>

namespace {

kernel::utreexo::AssumeState ValidState()
{
    kernel::utreexo::Hash first;
    kernel::utreexo::Hash second;
    first.fill(0x11);
    second.fill(0x22);
    return kernel::utreexo::AssumeState{
        .network = ChainType::REGTEST,
        .genesis_block_hash = uint256::ONE,
        .profile = std::string{kernel::utreexo::COMPATIBILITY_PROFILE},
        .height = 42,
        .block_hash = uint256{2},
        .chainwork = uint256{3},
        .stump = kernel::utreexo::Stump{
            .num_leaves = 3,
            .roots = {first, second},
        },
    };
}

} // namespace

BOOST_AUTO_TEST_SUITE(utreexo_assume_tests)

BOOST_AUTO_TEST_CASE(canonical_state_id)
{
    const kernel::utreexo::AssumeState state{ValidState()};
    const auto serialized{state.Serialize()};
    BOOST_REQUIRE(serialized);
    BOOST_REQUIRE_EQUAL(serialized->size(), 4U + 1U + 1U + state.profile.size() + 32U + 4U +
                                                32U + 32U + 16U + 64U);
    BOOST_CHECK_EQUAL(HexStr(std::span{serialized->data(), 6}), "010000000311");
    BOOST_CHECK_EQUAL(std::string(serialized->begin() + 6,
                                  serialized->begin() + 6 + state.profile.size()),
                      state.profile);

    const auto state_id{state.StateId()};
    BOOST_REQUIRE(state_id);
    BOOST_CHECK_EQUAL(HexStr(*state_id),
                      "df1312769cd52086cb43f9257924cd140f6161744584f183fd784ff4c9190db5");

    auto changed{state};
    changed.height++;
    BOOST_REQUIRE(changed.StateId());
    BOOST_CHECK(*changed.StateId() != *state_id);
    changed = state;
    changed.network = ChainType::SIGNET;
    BOOST_REQUIRE(changed.StateId());
    BOOST_CHECK(*changed.StateId() != *state_id);
}

BOOST_AUTO_TEST_CASE(reject_invalid_fields)
{
    auto state{ValidState()};
    state.height = -1;
    BOOST_REQUIRE(!state.Serialize());
    BOOST_CHECK(state.Serialize().error() == kernel::utreexo::AssumeStateError::INVALID_HEIGHT);

    state = ValidState();
    state.genesis_block_hash.SetNull();
    BOOST_REQUIRE(!state.Serialize());
    BOOST_CHECK(state.Serialize().error() == kernel::utreexo::AssumeStateError::INVALID_GENESIS);

    state = ValidState();
    state.block_hash.SetNull();
    BOOST_REQUIRE(!state.Serialize());
    BOOST_CHECK(state.Serialize().error() == kernel::utreexo::AssumeStateError::INVALID_BLOCK);

    state = ValidState();
    state.chainwork.SetNull();
    BOOST_REQUIRE(!state.Serialize());
    BOOST_CHECK(state.Serialize().error() == kernel::utreexo::AssumeStateError::INVALID_CHAINWORK);

    state = ValidState();
    state.profile.clear();
    BOOST_REQUIRE(!state.Serialize());
    BOOST_CHECK(state.Serialize().error() == kernel::utreexo::AssumeStateError::INVALID_PROFILE);

    state = ValidState();
    state.stump.roots.pop_back();
    BOOST_REQUIRE(!state.Serialize());
    BOOST_CHECK(state.Serialize().error() == kernel::utreexo::AssumeStateError::INVALID_STUMP);
}

BOOST_AUTO_TEST_SUITE_END()
