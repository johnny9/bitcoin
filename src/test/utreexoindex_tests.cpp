// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit-license.php.

#include <chain.h>
#include <common/args.h>
#include <dbwrapper.h>
#include <index/utreexoindex.h>
#include <interfaces/chain.h>
#include <kernel/utreexo/leaf.h>
#include <kernel/utreexo/stump.h>
#include <primitives/block.h>
#include <script/script.h>
#include <serialize.h>
#include <sync.h>
#include <test/util/setup_common.h>
#include <util/byte_units.h>
#include <util/check.h>
#include <validation.h>

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include <boost/test/unit_test.hpp>

namespace {

struct TestStumpRecord {
    uint64_t num_leaves{0};
    std::vector<kernel::utreexo::Hash> roots;

    SERIALIZE_METHODS(TestStumpRecord, obj) { READWRITE(obj.num_leaves, obj.roots); }
};

struct TestCheckpointFailureRecord {
    std::string reason;
    int height{0};
    uint256 block_hash;
    TestStumpRecord state;

    SERIALIZE_METHODS(TestCheckpointFailureRecord, obj)
    {
        READWRITE(obj.reason, obj.height, obj.block_hash, obj.state);
    }
};

} // namespace

BOOST_AUTO_TEST_SUITE(utreexoindex_tests)

BOOST_FIXTURE_TEST_CASE(incompatible_history_and_checkpoint_failure_fail_fast, TestChain100Setup)
{
    const fs::path index_path{gArgs.GetDataDirNet() / "indexes" / "utreexo"};
    const auto build_index = [&](bool wipe) {
        auto index{std::make_unique<UtreexoIndex>(
            interfaces::MakeChain(m_node), 1_MiB, ChainType::REGTEST,
            /*f_memory=*/false, wipe, UtreexoMode::ROOTS)};
        BOOST_REQUIRE(index->Init());
        index->Sync();
        Assert(m_node.chainman)->ActiveChainstate().ForceFlushStateToDisk();
        m_node.chain->context()->validation_signals->SyncWithValidationInterfaceQueue();
        index->Stop();
    };

    build_index(/*wipe=*/true);
    {
        CDBWrapper db{DBParams{
            .path = index_path / "db",
            .cache_bytes = 1_MiB,
            .obfuscate = false,
            .bloom_filter = false,
        }};
        db.Write(uint8_t{'V'}, uint32_t{2}, /*fSync=*/true);
    }
    {
        UtreexoIndex incompatible{interfaces::MakeChain(m_node), 1_MiB, ChainType::REGTEST,
                                  /*f_memory=*/false, /*f_wipe=*/false, UtreexoMode::ROOTS};
        BOOST_CHECK(!incompatible.Init());
    }

    build_index(/*wipe=*/true);
    {
        CDBWrapper db{DBParams{
            .path = index_path / "db",
            .cache_bytes = 1_MiB,
            .obfuscate = false,
            .bloom_filter = false,
        }};
        db.Write(uint8_t{'F'}, TestCheckpointFailureRecord{
            .reason = "test checkpoint mismatch",
            .height = 50,
            .block_hash = uint256::ONE,
            .state = {},
        }, /*fSync=*/true);
    }
    {
        UtreexoIndex failed{interfaces::MakeChain(m_node), 1_MiB, ChainType::REGTEST,
                            /*f_memory=*/false, /*f_wipe=*/false, UtreexoMode::ROOTS};
        BOOST_CHECK(!failed.Init());
    }

    // Only an explicit Utreexo wipe clears either fail-fast condition.
    build_index(/*wipe=*/true);
}

BOOST_FIXTURE_TEST_CASE(initial_sync_and_restart, TestChain100Setup)
{
    UtreexoIndex index{interfaces::MakeChain(m_node), 1_MiB, ChainType::REGTEST,
                       /*f_memory=*/true};
    BOOST_REQUIRE(index.Init());
    index.Sync();

    const CBlockIndex* tip;
    const CBlockIndex* genesis;
    std::vector<const CBlockIndex*> chain;
    {
        LOCK(cs_main);
        tip = m_node.chainman->ActiveChain().Tip();
        genesis = m_node.chainman->ActiveChain().Genesis();
        for (int height{0}; height <= tip->nHeight; ++height) {
            chain.push_back(m_node.chainman->ActiveChain()[height]);
        }
    }

    const auto genesis_state{index.LookUpState(*genesis)};
    BOOST_REQUIRE(genesis_state);
    BOOST_CHECK_EQUAL(genesis_state->num_leaves, 0U);
    BOOST_CHECK(genesis_state->roots.empty());
    BOOST_CHECK(!index.LookUpProof(*genesis));

    kernel::utreexo::Stump expected;
    for (size_t height{1}; height < chain.size(); ++height) {
        CBlock block;
        BOOST_REQUIRE(m_node.chainman->m_blockman.ReadBlock(block, *chain[height]));
        std::vector<kernel::utreexo::Hash> additions;
        for (const auto& tx : block.vtx) {
            for (uint32_t output_index{0}; output_index < tx->vout.size(); ++output_index) {
                const CTxOut& output{tx->vout[output_index]};
                if (kernel::utreexo::IsUnspendable(output.scriptPubKey)) continue;
                additions.push_back(kernel::utreexo::HashLeaf(kernel::utreexo::LeafData{
                    .block_hash = chain[height]->GetBlockHash(),
                    .outpoint = COutPoint{tx->GetHash(), output_index},
                    .height = static_cast<uint32_t>(height),
                    .is_coinbase = tx->IsCoinBase(),
                    .amount = static_cast<uint64_t>(output.nValue),
                    .script_pub_key = output.scriptPubKey,
                }));
            }
        }
        const auto updated{expected.Update({}, additions, {})};
        BOOST_REQUIRE(updated.has_value());
        expected = *updated;
    }

    const auto tip_state{index.LookUpState(*tip)};
    BOOST_REQUIRE(tip_state);
    BOOST_CHECK_EQUAL(tip_state->num_leaves, expected.num_leaves);
    BOOST_CHECK(tip_state->roots == expected.roots);

    // Commit the locator and Stump atomically, then exercise startup replay of
    // the immutable block deltas.
    Assert(m_node.chainman)->ActiveChainstate().ForceFlushStateToDisk();
    m_node.chain->context()->validation_signals->SyncWithValidationInterfaceQueue();
    index.Stop();
    BOOST_REQUIRE(index.Init());
    const auto restarted_state{index.LookUpState(*tip)};
    BOOST_REQUIRE(restarted_state);
    BOOST_CHECK(*restarted_state == *tip_state);
    index.Stop();
}

BOOST_FIXTURE_TEST_CASE(bridge_block_proofs, TestChain100Setup)
{
    UtreexoIndex index{interfaces::MakeChain(m_node), 1_MiB, ChainType::REGTEST,
                       /*f_memory=*/true,
                       /*f_wipe=*/false, UtreexoMode::BRIDGE};
    BOOST_REQUIRE(index.Init());
    index.Sync();

    std::vector<const CBlockIndex*> chain;
    {
        LOCK(cs_main);
        const CBlockIndex* tip{m_node.chainman->ActiveChain().Tip()};
        for (int height{0}; height <= tip->nHeight; ++height) {
            chain.push_back(m_node.chainman->ActiveChain()[height]);
        }
    }
    BOOST_CHECK(index.IsProofReady());

    UtreexoState parent;
    for (const CBlockIndex* block : chain) {
        const auto proof{index.LookUpProof(*block)};
        const auto state{index.LookUpState(*block)};
        BOOST_REQUIRE(proof);
        BOOST_REQUIRE(state);
        BOOST_CHECK(proof->block_hash == block->GetBlockHash());
        BOOST_CHECK_EQUAL(proof->height, block->nHeight);
        BOOST_CHECK(proof->parent_state == parent);
        BOOST_CHECK(proof->state == *state);
        BOOST_CHECK(proof->proof.targets.empty());
        BOOST_CHECK(proof->proof.hashes.empty());
        BOOST_CHECK(proof->leaf_data.empty());
        parent = *state;
    }
    index.Stop();
}

BOOST_FIXTURE_TEST_CASE(archive_block_proofs_survive_restart, TestChain100Setup)
{
    UtreexoIndex index{interfaces::MakeChain(m_node), 1_MiB, ChainType::REGTEST,
                       /*f_memory=*/true,
                       /*f_wipe=*/false, UtreexoMode::ARCHIVE};
    BOOST_REQUIRE(index.Init());
    index.Sync();

    std::vector<const CBlockIndex*> chain;
    {
        LOCK(cs_main);
        const CBlockIndex* tip{m_node.chainman->ActiveChain().Tip()};
        for (int height{0}; height <= tip->nHeight; ++height) {
            chain.push_back(m_node.chainman->ActiveChain()[height]);
        }
    }

    BOOST_CHECK(index.IsProofReady());
    BOOST_CHECK(index.CanServeArchiveProofs());
    const UtreexoStorageInfo storage{index.GetStorageInfo()};
    BOOST_CHECK_EQUAL(storage.archived_proofs, chain.size());
    BOOST_CHECK_GT(storage.archive_bytes, 0U);
    for (const CBlockIndex* block : chain) {
        const auto proof{index.LookUpProof(*block)};
        BOOST_REQUIRE(proof);
        BOOST_CHECK(proof->block_hash == block->GetBlockHash());
        BOOST_CHECK_EQUAL(proof->height, block->nHeight);
    }

    Assert(m_node.chainman)->ActiveChainstate().ForceFlushStateToDisk();
    m_node.chain->context()->validation_signals->SyncWithValidationInterfaceQueue();
    index.Stop();
    BOOST_REQUIRE(index.Init());
    BOOST_CHECK(index.CanServeArchiveProofs());
    BOOST_REQUIRE(index.LookUpProof(*chain.front()));
    BOOST_REQUIRE(index.LookUpProof(*chain.back()));
    index.Stop();
}

BOOST_FIXTURE_TEST_CASE(checkpoint_gates_proof_serving, TestChain100Setup)
{
    UtreexoIndex index{interfaces::MakeChain(m_node), 1_MiB, ChainType::MAIN,
                       /*f_memory=*/true, /*f_wipe=*/false, UtreexoMode::BRIDGE};
    BOOST_REQUIRE(index.Init());
    index.Sync();

    const CBlockIndex* tip;
    {
        LOCK(cs_main);
        tip = m_node.chainman->ActiveChain().Tip();
    }
    BOOST_REQUIRE(index.GetCheckpoint());
    BOOST_CHECK_GT(index.GetCheckpoint()->height, tip->nHeight);
    BOOST_CHECK(index.GetStorageInfo().recording);
    BOOST_CHECK(!index.GetCurrentState());
    BOOST_CHECK(!index.LookUpState(*tip));
    BOOST_CHECK(!index.IsCheckpointVerified());
    BOOST_CHECK(!index.IsProofReady());
    BOOST_CHECK(!index.CanServeProofs());
    BOOST_CHECK(!index.LookUpProof(*tip));

    Assert(m_node.chainman)->ActiveChainstate().ForceFlushStateToDisk();
    m_node.chain->context()->validation_signals->SyncWithValidationInterfaceQueue();
    index.Stop();
    BOOST_REQUIRE(index.Init());
    BOOST_CHECK(index.GetStorageInfo().recording);
    BOOST_CHECK(!index.GetCurrentState());
    BOOST_CHECK(!index.IsProofReady());
    BOOST_CHECK(!index.CanServeProofs());
    index.Stop();
}

BOOST_FIXTURE_TEST_CASE(record_mode_checkpoint_transition, TestChain100Setup)
{
    std::vector<const CBlockIndex*> chain;
    {
        LOCK(cs_main);
        const CBlockIndex* tip{m_node.chainman->ActiveChain().Tip()};
        for (int height{0}; height <= tip->nHeight; ++height) {
            chain.push_back(m_node.chainman->ActiveChain()[height]);
        }
    }
    constexpr int CHECKPOINT_HEIGHT{50};
    BOOST_REQUIRE_GT(chain.size(), static_cast<size_t>(CHECKPOINT_HEIGHT + 1));

    UtreexoState checkpoint_state;
    UtreexoState tip_state;
    {
        UtreexoIndex oracle{interfaces::MakeChain(m_node), 1_MiB, ChainType::REGTEST,
                            /*f_memory=*/true};
        BOOST_REQUIRE(oracle.Init());
        oracle.Sync();
        const auto checkpoint{oracle.LookUpState(*chain[CHECKPOINT_HEIGHT])};
        const auto tip{oracle.LookUpState(*chain.back())};
        BOOST_REQUIRE(checkpoint);
        BOOST_REQUIRE(tip);
        checkpoint_state = *checkpoint;
        tip_state = *tip;
        oracle.Stop();
    }

    const kernel::utreexo::Checkpoint checkpoint{
        .height = CHECKPOINT_HEIGHT,
        .block_hash = chain[CHECKPOINT_HEIGHT]->GetBlockHash(),
        .stump = kernel::utreexo::Stump{
            .num_leaves = checkpoint_state.num_leaves,
            .roots = checkpoint_state.roots,
        },
    };
    UtreexoIndex index{interfaces::MakeChain(m_node), 1_MiB, ChainType::REGTEST,
                       /*f_memory=*/true, /*f_wipe=*/false, UtreexoMode::BRIDGE,
                       /*signet_challenge=*/{}, checkpoint};
    BOOST_REQUIRE(index.Init());
    index.Sync();

    BOOST_CHECK(index.IsCheckpointVerified());
    BOOST_CHECK(index.IsProofReady());
    BOOST_CHECK(index.CanServeProofs());
    BOOST_CHECK(!index.GetStorageInfo().recording);
    BOOST_CHECK_EQUAL(index.GetStorageInfo().stats.hash_all_calls, 1U);
    // Record mode does not claim historical Stumps or proofs. The checkpoint
    // itself and every later normally hashed state are complete.
    BOOST_CHECK(!index.LookUpState(*chain[CHECKPOINT_HEIGHT - 1]));
    BOOST_CHECK(!index.LookUpProof(*chain[CHECKPOINT_HEIGHT]));
    const auto indexed_checkpoint{index.LookUpState(*chain[CHECKPOINT_HEIGHT])};
    const auto indexed_tip{index.LookUpState(*chain.back())};
    BOOST_REQUIRE(indexed_checkpoint);
    BOOST_REQUIRE(indexed_tip);
    BOOST_CHECK(*indexed_checkpoint == checkpoint_state);
    BOOST_CHECK(*indexed_tip == tip_state);
    BOOST_REQUIRE(index.LookUpProof(*chain[CHECKPOINT_HEIGHT + 1]));

    Assert(m_node.chainman)->ActiveChainstate().ForceFlushStateToDisk();
    m_node.chain->context()->validation_signals->SyncWithValidationInterfaceQueue();
    index.Stop();
    BOOST_REQUIRE(index.Init());
    BOOST_CHECK(index.IsCheckpointVerified());
    BOOST_CHECK(index.IsProofReady());
    BOOST_CHECK(index.CanServeProofs());
    BOOST_REQUIRE(index.LookUpState(*chain[CHECKPOINT_HEIGHT]));
    BOOST_REQUIRE(index.LookUpProof(*chain[CHECKPOINT_HEIGHT + 1]));
    index.Stop();
}

BOOST_FIXTURE_TEST_CASE(record_mode_preserves_existing_forest_progress, TestChain100Setup)
{
    CBlockIndex* transition_tip;
    {
        LOCK(cs_main);
        transition_tip = m_node.chainman->ActiveChain().Tip();
    }
    BOOST_REQUIRE(transition_tip);
    const int transition_height{transition_tip->nHeight};

    // Model a bridge built by an older binary: its Forest is complete but it
    // has not yet reached the compatibility checkpoint or entered record mode.
    {
        UtreexoIndex existing{interfaces::MakeChain(m_node), 1_MiB, ChainType::REGTEST,
                              /*f_memory=*/false, /*f_wipe=*/true, UtreexoMode::ROOTS};
        BOOST_REQUIRE(existing.Init());
        existing.Sync();
        BOOST_REQUIRE(existing.LookUpState(*transition_tip));
        Assert(m_node.chainman)->ActiveChainstate().ForceFlushStateToDisk();
        m_node.chain->context()->validation_signals->SyncWithValidationInterfaceQueue();
        existing.Stop();
    }

    constexpr int EXTRA_BLOCKS{30};
    for (int i{0}; i < EXTRA_BLOCKS; ++i) {
        CreateAndProcessBlock({}, CScript() << OP_TRUE);
    }
    std::vector<CBlockIndex*> chain;
    {
        LOCK(cs_main);
        CBlockIndex* tip{m_node.chainman->ActiveChain().Tip()};
        for (int height{0}; height <= tip->nHeight; ++height) {
            chain.push_back(m_node.chainman->ActiveChain()[height]);
        }
    }
    const int checkpoint_height{transition_height + 20};
    BOOST_REQUIRE_GT(chain.size(), static_cast<size_t>(checkpoint_height + 1));

    UtreexoState checkpoint_state;
    UtreexoState tip_state;
    {
        UtreexoIndex oracle{interfaces::MakeChain(m_node), 1_MiB, ChainType::REGTEST,
                            /*f_memory=*/true};
        BOOST_REQUIRE(oracle.Init());
        oracle.Sync();
        const auto checkpoint{oracle.LookUpState(*chain[checkpoint_height])};
        const auto tip{oracle.LookUpState(*chain.back())};
        BOOST_REQUIRE(checkpoint);
        BOOST_REQUIRE(tip);
        checkpoint_state = *checkpoint;
        tip_state = *tip;
        oracle.Stop();
    }
    const kernel::utreexo::Checkpoint checkpoint{
        .height = checkpoint_height,
        .block_hash = chain[checkpoint_height]->GetBlockHash(),
        .stump = kernel::utreexo::Stump{
            .num_leaves = checkpoint_state.num_leaves,
            .roots = checkpoint_state.roots,
        },
    };

    // Keep the future checkpoint branch available while restoring the active
    // tip to the exact legacy Forest marker. This lets the upgraded index
    // become synced before the reorg crosses that marker.
    {
        BlockValidationState state;
        BOOST_REQUIRE(m_node.chainman->ActiveChainstate().InvalidateBlock(
            state, chain[transition_height + 1]));
    }
    BOOST_CHECK(WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip()) == transition_tip);

    UtreexoIndex upgraded{interfaces::MakeChain(m_node), 1_MiB, ChainType::REGTEST,
                          /*f_memory=*/false, /*f_wipe=*/false, UtreexoMode::BRIDGE,
                          /*signet_challenge=*/{}, checkpoint};
    BOOST_REQUIRE(upgraded.Init());
    // Init durably changes only the mode marker. The prior tip and its complete
    // Stump remain the authenticated recovery boundary.
    BOOST_CHECK(upgraded.GetStorageInfo().recording);
    BOOST_REQUIRE(upgraded.LookUpState(*transition_tip));
    BOOST_CHECK(!upgraded.GetCurrentState());

    // Exercise a restart in the marker-only transition window, before a
    // deferred-hash block has been appended or the BaseIndex marker rewritten.
    upgraded.Stop();
    BOOST_REQUIRE(upgraded.Init());
    BOOST_CHECK(upgraded.GetStorageInfo().recording);
    BOOST_REQUIRE(upgraded.LookUpState(*transition_tip));

    // A reorg crossing the exact runtime-upgrade boundary restores a legacy
    // undo record with no recording flag. The index must immediately re-enter
    // record mode at the fully hashed parent instead of continuing normally.
    {
        BlockValidationState state;
        BOOST_REQUIRE(m_node.chainman->ActiveChainstate().InvalidateBlock(
            state, transition_tip));
    }
    CreateAndProcessBlock({}, CScript() << OP_TRUE);
    BOOST_REQUIRE(upgraded.BlockUntilSyncedToCurrentChain());
    BOOST_CHECK_EQUAL(upgraded.GetSummary().best_block_height, transition_height);
    BOOST_CHECK(upgraded.GetStorageInfo().recording);
    {
        LOCK(cs_main);
        m_node.chainman->ActiveChainstate().ResetBlockFailureFlags(transition_tip);
        m_node.chainman->RecalculateBestHeader();
    }
    {
        BlockValidationState state;
        BOOST_REQUIRE(m_node.chainman->ActiveChainstate().ActivateBestChain(state));
    }
    BOOST_REQUIRE(upgraded.BlockUntilSyncedToCurrentChain());

    BOOST_CHECK(!upgraded.GetStorageInfo().recording);
    BOOST_CHECK(upgraded.IsCheckpointVerified());
    BOOST_CHECK(upgraded.IsProofReady());
    BOOST_CHECK(upgraded.CanServeProofs());
    BOOST_CHECK_EQUAL(upgraded.GetStorageInfo().stats.hash_all_calls, 1U);
    const auto indexed_checkpoint{upgraded.LookUpState(*chain[checkpoint_height])};
    const auto indexed_tip{upgraded.LookUpState(*chain.back())};
    BOOST_REQUIRE(indexed_checkpoint);
    BOOST_REQUIRE(indexed_tip);
    BOOST_CHECK(*indexed_checkpoint == checkpoint_state);
    BOOST_CHECK(*indexed_tip == tip_state);
    BOOST_REQUIRE(upgraded.LookUpProof(*chain[checkpoint_height + 1]));
    upgraded.Stop();
}

BOOST_AUTO_TEST_SUITE_END()
