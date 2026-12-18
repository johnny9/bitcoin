// Copyright (c) 2012-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit.

#include <blockfilter.h>
#include <chain.h>
#include <index/blockfilterindex.h>
#include <interfaces/chain.h>
#include <key_io.h>
#include <node/blockstorage.h>
#include <script/descriptor.h>
#include <test/util/common.h>
#include <test/util/logging.h>
#include <test/util/setup_common.h>
#include <test/util/validation.h>
#include <undo.h>
#include <univalue.h>
#include <util/byte_units.h>
#include <util/check.h>
#include <validation.h>
#include <wallet/context.h>
#include <wallet/history_recovery.h>
#include <wallet/imports.h>
#include <wallet/receive.h>
#include <wallet/scan.h>
#include <wallet/scriptpubkeyman.h>
#include <wallet/test/util.h>
#include <wallet/test/wallet_test_fixture.h>
#include <wallet/wallet.h>
#include <wallet/walletdb.h>

#include <boost/test/unit_test.hpp>

#include <atomic>
#include <cassert>
#include <chrono>
#include <condition_variable>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

using node::MAX_BLOCKFILE_SIZE;

namespace wallet {

BOOST_FIXTURE_TEST_SUITE(rescan_tests, WalletTestingSetup)

BOOST_FIXTURE_TEST_CASE(scan_for_wallet_transactions, TestChain100Setup)
{
    // Cap last block file size, and mine new block in a new block file.
    CBlockIndex* oldTip = WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain().Tip());
    WITH_LOCK(::cs_main, m_node.chainman->m_blockman.GetBlockFileInfo(oldTip->GetBlockPos().nFile)->nSize = MAX_BLOCKFILE_SIZE);
    CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
    CBlockIndex* newTip = WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain().Tip());

    // Verify Scan fails to read an unknown start block.
    {
        CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
        {
            LOCK(wallet.cs_wallet);
            LOCK(Assert(m_node.chainman)->GetMutex());
            wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
            wallet.SetLastBlockProcessed(m_node.chainman->ActiveChain().Height(), m_node.chainman->ActiveChain().Tip()->GetBlockHash());
        }
        AddKey(wallet, coinbaseKey);
        WalletRescanReserver reserver(wallet);
        reserver.reserve();
        ScanResult result = wallet.Scanner().Scan(/*start_block=*/{}, /*start_height=*/0, /*max_height=*/{}, reserver, /*save_progress=*/false);
        BOOST_CHECK_EQUAL(result.status, ScanResult::FAILURE);
        BOOST_CHECK(result.last_failed_block.IsNull());
        BOOST_CHECK(result.last_scanned_block.IsNull());
        BOOST_CHECK(!result.last_scanned_height);
        BOOST_CHECK_EQUAL(GetBalance(wallet).m_mine_immature, 0);
    }

    // Verify Scan picks up transactions in both the old
    // and new block files.
    {
        CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
        {
            LOCK(wallet.cs_wallet);
            LOCK(Assert(m_node.chainman)->GetMutex());
            wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
            wallet.SetLastBlockProcessed(newTip->nHeight, newTip->GetBlockHash());
        }
        AddKey(wallet, coinbaseKey);
        WalletRescanReserver reserver(wallet);
        std::chrono::steady_clock::time_point fake_time;
        reserver.setNow([&] { fake_time += 60s; return fake_time; });
        reserver.reserve();

        {
            CBlockLocator locator;
            BOOST_CHECK(WalletBatch{wallet.GetDatabase()}.ReadBestBlock(locator));
            BOOST_REQUIRE(!locator.IsNull());
            BOOST_CHECK(locator.vHave.front() == newTip->GetBlockHash());
        }

        ScanResult result = wallet.Scanner().Scan(/*start_block=*/oldTip->GetBlockHash(), /*start_height=*/oldTip->nHeight, /*max_height=*/{}, reserver, /*save_progress=*/true);
        BOOST_CHECK_EQUAL(result.status, ScanResult::SUCCESS);
        BOOST_CHECK(result.last_failed_block.IsNull());
        BOOST_CHECK_EQUAL(result.last_scanned_block, newTip->GetBlockHash());
        BOOST_CHECK_EQUAL(*result.last_scanned_height, newTip->nHeight);
        BOOST_CHECK_EQUAL(GetBalance(wallet).m_mine_immature, 100 * COIN);

        {
            CBlockLocator locator;
            BOOST_CHECK(WalletBatch{wallet.GetDatabase()}.ReadBestBlock(locator));
            BOOST_REQUIRE(!locator.IsNull());
            BOOST_CHECK(locator.vHave.front() == newTip->GetBlockHash());
        }
    }

    // Prune the older block file.
    int file_number;
    {
        LOCK(cs_main);
        file_number = oldTip->GetBlockPos().nFile;
        Assert(m_node.chainman)->m_blockman.PruneOneBlockFile(file_number);
    }
    m_node.chainman->m_blockman.UnlinkPrunedFiles({file_number});

    // Verify Scan only picks transactions in the new block
    // file.
    {
        CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
        {
            LOCK(wallet.cs_wallet);
            LOCK(Assert(m_node.chainman)->GetMutex());
            wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
            wallet.SetLastBlockProcessed(m_node.chainman->ActiveChain().Height(), m_node.chainman->ActiveChain().Tip()->GetBlockHash());
        }
        AddKey(wallet, coinbaseKey);
        WalletRescanReserver reserver(wallet);
        reserver.reserve();
        ScanResult result = wallet.Scanner().Scan(/*start_block=*/oldTip->GetBlockHash(), /*start_height=*/oldTip->nHeight, /*max_height=*/{}, reserver, /*save_progress=*/false);
        BOOST_CHECK_EQUAL(result.status, ScanResult::FAILURE);
        BOOST_CHECK_EQUAL(result.last_failed_block, oldTip->GetBlockHash());
        BOOST_CHECK_EQUAL(result.last_scanned_block, newTip->GetBlockHash());
        BOOST_CHECK_EQUAL(*result.last_scanned_height, newTip->nHeight);
        BOOST_CHECK_EQUAL(GetBalance(wallet).m_mine_immature, 50 * COIN);
    }

    // Prune the remaining block file.
    {
        LOCK(cs_main);
        file_number = newTip->GetBlockPos().nFile;
        Assert(m_node.chainman)->m_blockman.PruneOneBlockFile(file_number);
    }
    m_node.chainman->m_blockman.UnlinkPrunedFiles({file_number});

    // Verify Scan scans no blocks.
    {
        CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
        {
            LOCK(wallet.cs_wallet);
            LOCK(Assert(m_node.chainman)->GetMutex());
            wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
            wallet.SetLastBlockProcessed(m_node.chainman->ActiveChain().Height(), m_node.chainman->ActiveChain().Tip()->GetBlockHash());
        }
        AddKey(wallet, coinbaseKey);
        WalletRescanReserver reserver(wallet);
        reserver.reserve();
        ScanResult result = wallet.Scanner().Scan(/*start_block=*/oldTip->GetBlockHash(), /*start_height=*/oldTip->nHeight, /*max_height=*/{}, reserver, /*save_progress=*/false);
        BOOST_CHECK_EQUAL(result.status, ScanResult::FAILURE);
        BOOST_CHECK_EQUAL(result.last_failed_block, newTip->GetBlockHash());
        BOOST_CHECK(result.last_scanned_block.IsNull());
        BOOST_CHECK(!result.last_scanned_height);
        BOOST_CHECK_EQUAL(GetBalance(wallet).m_mine_immature, 0);
    }
}

BOOST_FIXTURE_TEST_CASE(scan_for_wallet_transactions_reorged_block, TestChain100Setup)
{
    BOOST_REQUIRE(InitBlockFilterIndex([&]{ return interfaces::MakeChain(m_node); }, BlockFilterType::BASIC, 1_MiB, /*f_memory=*/true));
    BlockFilterIndex& filter_index{*Assert(GetBlockFilterIndex(BlockFilterType::BASIC))};
    BOOST_REQUIRE(filter_index.Init());
    filter_index.Sync();

    // Reorg the tip out of the active chain: invalidate it, then mine a
    // longer replacement branch paying a script unrelated to the wallets
    // below.
    CBlockIndex* stale_block = WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain().Tip());
    const uint256 stale_hash{stale_block->GetBlockHash()};
    const int stale_height{stale_block->nHeight};
    BlockValidationState state;
    BOOST_REQUIRE(m_node.chainman->ActiveChainstate().InvalidateBlock(state, stale_block));
    const CScript replacement_script{GetScriptForRawPubKey(GenerateRandomKey().GetPubKey())};
    CreateAndProcessBlock({}, replacement_script);
    CreateAndProcessBlock({}, replacement_script);
    BOOST_REQUIRE(filter_index.BlockUntilSyncedToCurrentChain());
    {
        LOCK(Assert(m_node.chainman)->GetMutex());
        BOOST_REQUIRE(!m_node.chainman->ActiveChain().Contains(*stale_block));
        BOOST_REQUIRE_EQUAL(m_node.chainman->ActiveChain().Height(), stale_height + 1);
    }

    {
        BlockFilter filter;
        BOOST_REQUIRE(filter_index.LookupFilter(stale_block, filter));
    }

    // Test wallet whose scripts do not match the stale block's filter.
    {
        CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
        {
            LOCK(wallet.cs_wallet);
            LOCK(Assert(m_node.chainman)->GetMutex());
            wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
            wallet.SetLastBlockProcessed(m_node.chainman->ActiveChain().Height(), m_node.chainman->ActiveChain().Tip()->GetBlockHash());
        }
        WalletRescanReserver reserver(wallet);
        reserver.reserve();
        ScanResult result = wallet.Scanner().Scan(stale_hash, stale_height, /*max_height=*/{}, reserver, /*save_progress=*/false);
        BOOST_CHECK_EQUAL(result.status, ScanResult::SUCCESS);
        BOOST_CHECK(result.last_failed_block.IsNull());
        BOOST_CHECK_EQUAL(result.last_scanned_block, stale_hash);
        BOOST_CHECK_EQUAL(*result.last_scanned_height, stale_height);
    }

    // Test wallet whose scripts do match the stale block's filter.
    {
        CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
        {
            LOCK(wallet.cs_wallet);
            LOCK(Assert(m_node.chainman)->GetMutex());
            wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
            wallet.SetLastBlockProcessed(m_node.chainman->ActiveChain().Height(), m_node.chainman->ActiveChain().Tip()->GetBlockHash());
        }
        AddKey(wallet, coinbaseKey); // the stale block's coinbase pays coinbaseKey
        WalletRescanReserver reserver(wallet);
        reserver.reserve();
        ScanResult result = wallet.Scanner().Scan(stale_hash, stale_height, /*max_height=*/{}, reserver, /*save_progress=*/false);
        BOOST_CHECK_EQUAL(result.status, ScanResult::FAILURE);
        BOOST_CHECK_EQUAL(result.last_failed_block, stale_hash);
        BOOST_CHECK(result.last_scanned_block.IsNull());
        BOOST_CHECK(!result.last_scanned_height);
        BOOST_CHECK(WITH_LOCK(wallet.cs_wallet, return wallet.mapWallet.empty()));
    }

    // Prune the stale block's file — the block is now not active AND unreadable.
    int file_number;
    {
        LOCK(cs_main);
        file_number = stale_block->GetBlockPos().nFile;
        Assert(m_node.chainman)->m_blockman.PruneOneBlockFile(file_number);
    }
    m_node.chainman->m_blockman.UnlinkPrunedFiles({file_number});

    {
        CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
        {
            LOCK(wallet.cs_wallet);
            LOCK(Assert(m_node.chainman)->GetMutex());
            wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
            wallet.SetLastBlockProcessed(m_node.chainman->ActiveChain().Height(), m_node.chainman->ActiveChain().Tip()->GetBlockHash());
        }
        AddKey(wallet, coinbaseKey);
        WalletRescanReserver reserver(wallet);
        reserver.reserve();
        ScanResult result = wallet.Scanner().Scan(stale_hash, stale_height, /*max_height=*/{}, reserver, /*save_progress=*/false);
        BOOST_CHECK_EQUAL(result.status, ScanResult::FAILURE);
        BOOST_CHECK_EQUAL(result.last_failed_block, stale_hash);
        BOOST_CHECK(result.last_scanned_block.IsNull());
        BOOST_CHECK(!result.last_scanned_height);
        BOOST_CHECK(WITH_LOCK(wallet.cs_wallet, return wallet.mapWallet.empty()));
    }

    StopIndex(filter_index, m_node);
    BOOST_REQUIRE(DestroyBlockFilterIndex(BlockFilterType::BASIC));
}

BOOST_FIXTURE_TEST_CASE(scan_for_wallet_transactions_abort, TestChain100Setup)
{
    CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
    uint256 genesis_hash;
    {
        LOCK(wallet.cs_wallet);
        LOCK(Assert(m_node.chainman)->GetMutex());
        wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        wallet.SetLastBlockProcessed(m_node.chainman->ActiveChain().Height(), m_node.chainman->ActiveChain().Tip()->GetBlockHash());
        genesis_hash = m_node.chainman->ActiveChain().Genesis()->GetBlockHash();
    }

    // An abort requested while no rescan is held is stale and must
    // not cancel a later scan.
    wallet.Scanner().Abort();
    WalletRescanReserver reserver(wallet);
    BOOST_CHECK(reserver.reserve());
    BOOST_CHECK(!wallet.Scanner().IsAborting());

    // An abort requested after the reservation but before the scan starts
    // (e.g. while importdescriptors is still deriving keys) must cancel the
    // scan.
    wallet.Scanner().Abort();
    ScanResult result = wallet.Scanner().Scan(genesis_hash, /*start_height=*/0, /*max_height=*/{}, reserver, /*save_progress=*/false);
    BOOST_CHECK_EQUAL(result.status, ScanResult::USER_ABORT);
    BOOST_CHECK(result.last_scanned_block.IsNull());
    BOOST_CHECK(!result.last_scanned_height);
    BOOST_CHECK(result.last_failed_block.IsNull());
}

BOOST_FIXTURE_TEST_CASE(wallet_rescan_reserver, TestingSetup)
{
    CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());

    // No scan in progress: accessors report idle state.
    BOOST_CHECK(!wallet.Scanner().IsScanning());
    BOOST_CHECK(wallet.Scanner().ScanningDuration() == SteadyClock::duration{});
    BOOST_CHECK_EQUAL(wallet.Scanner().ScanningProgress(), 0.0);

    {
        WalletRescanReserver first_reserver(wallet);
        BOOST_CHECK(first_reserver.reserve());
        BOOST_CHECK(first_reserver.isReserved());
        BOOST_CHECK(wallet.Scanner().IsScanning());
        BOOST_CHECK(!wallet.Scanner().IsScanningWithPassphrase());
        BOOST_CHECK_EQUAL(wallet.Scanner().ScanningProgress(), 0.0);

        // Only one reservation can be held at a time.
        WalletRescanReserver second_reserver(wallet);
        BOOST_CHECK(!second_reserver.reserve());
        BOOST_CHECK(!second_reserver.isReserved());
    }
    // Destroying the reserver (RAII) clears the scanning state.
    BOOST_CHECK(!wallet.Scanner().IsScanning());

    {
        WalletRescanReserver passphrase_reserver(wallet);
        BOOST_CHECK(passphrase_reserver.reserve(/*with_passphrase=*/true));
        BOOST_CHECK(wallet.Scanner().IsScanningWithPassphrase());
    }
    BOOST_CHECK(!wallet.Scanner().IsScanningWithPassphrase());
}

BOOST_FIXTURE_TEST_CASE(scan_for_wallet_transactions_bounded, TestChain100Setup)
{
    uint256 genesis_hash, max_hash, tip_hash;
    int max_height, tip_height;
    {
        LOCK(Assert(m_node.chainman)->GetMutex());
        genesis_hash = m_node.chainman->ActiveChain().Genesis()->GetBlockHash();
        tip_height = m_node.chainman->ActiveChain().Height();
        tip_hash = m_node.chainman->ActiveChain().Tip()->GetBlockHash();
        max_height = tip_height - 2;
        max_hash = m_node.chainman->ActiveChain()[max_height]->GetBlockHash();
    }

    // A scan with max_height set stops exactly at max_height and does not
    // sync any blocks beyond it.
    {
        CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
        {
            LOCK(wallet.cs_wallet);
            wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
            wallet.SetLastBlockProcessed(tip_height, tip_hash);
        }
        AddKey(wallet, coinbaseKey);
        WalletRescanReserver reserver(wallet);
        reserver.reserve();
        ScanResult result = wallet.Scanner().Scan(genesis_hash, /*start_height=*/0, max_height, reserver, /*save_progress=*/false);
        BOOST_CHECK_EQUAL(result.status, ScanResult::SUCCESS);
        BOOST_CHECK(result.last_failed_block.IsNull());
        BOOST_CHECK_EQUAL(result.last_scanned_block, max_hash);
        BOOST_CHECK_EQUAL(*result.last_scanned_height, max_height);
        // One coinbase per block from height 1 through max_height.
        BOOST_CHECK_EQUAL(WITH_LOCK(wallet.cs_wallet, return wallet.mapWallet.size()), static_cast<size_t>(max_height));
    }

    // A single-block range (start == max_height == tip) scans exactly that
    // block.
    {
        CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
        {
            LOCK(wallet.cs_wallet);
            wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
            wallet.SetLastBlockProcessed(tip_height, tip_hash);
        }
        AddKey(wallet, coinbaseKey);
        WalletRescanReserver reserver(wallet);
        reserver.reserve();
        ScanResult result = wallet.Scanner().Scan(tip_hash, tip_height, tip_height, reserver, /*save_progress=*/false);
        BOOST_CHECK_EQUAL(result.status, ScanResult::SUCCESS);
        BOOST_CHECK(result.last_failed_block.IsNull());
        BOOST_CHECK_EQUAL(result.last_scanned_block, tip_hash);
        BOOST_CHECK_EQUAL(*result.last_scanned_height, tip_height);
        BOOST_CHECK_EQUAL(WITH_LOCK(wallet.cs_wallet, return wallet.mapWallet.size()), 1U);
    }
}

BOOST_FIXTURE_TEST_CASE(scan_for_wallet_transactions_tip_extension, TestChain100Setup)
{
    CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
    uint256 genesis_hash;
    int start_tip_height{0};
    {
        LOCK(wallet.cs_wallet);
        LOCK(Assert(m_node.chainman)->GetMutex());
        wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        start_tip_height = m_node.chainman->ActiveChain().Height();
        wallet.SetLastBlockProcessed(start_tip_height, m_node.chainman->ActiveChain().Tip()->GetBlockHash());
        genesis_hash = m_node.chainman->ActiveChain().Genesis()->GetBlockHash();
    }
    AddKey(wallet, coinbaseKey);

    // Connect a block while the scan is running (the handler fires on the
    // scanning thread as the scan starts) and advance the wallet's tip, as
    // the blockConnected notification would. The scan must pick up the new
    // tip instead of stopping at the height it started with.
    uint256 new_tip_hash;
    bool extended{false};
    auto handler = wallet.ShowProgress.connect([&](const std::string&, int) {
        if (extended) return;
        extended = true;
        CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
        LOCK(wallet.cs_wallet);
        LOCK(Assert(m_node.chainman)->GetMutex());
        const CBlockIndex* new_tip = m_node.chainman->ActiveChain().Tip();
        new_tip_hash = new_tip->GetBlockHash();
        wallet.SetLastBlockProcessed(new_tip->nHeight, new_tip_hash);
    });

    WalletRescanReserver reserver(wallet);
    reserver.reserve();
    ScanResult result = wallet.Scanner().Scan(genesis_hash, /*start_height=*/0, /*max_height=*/{}, reserver, /*save_progress=*/false);
    handler.disconnect();
    BOOST_CHECK_EQUAL(result.status, ScanResult::SUCCESS);
    BOOST_CHECK_EQUAL(result.last_scanned_block, new_tip_hash);
    BOOST_CHECK_EQUAL(*result.last_scanned_height, start_tip_height + 1);
}

BOOST_FIXTURE_TEST_CASE(scan_for_wallet_transactions_no_progress_saved, TestChain100Setup)
{
    CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
    uint256 genesis_hash, tip_hash;
    int max_height;
    {
        LOCK(wallet.cs_wallet);
        LOCK(Assert(m_node.chainman)->GetMutex());
        wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        tip_hash = m_node.chainman->ActiveChain().Tip()->GetBlockHash();
        wallet.SetLastBlockProcessed(m_node.chainman->ActiveChain().Height(), tip_hash);
        genesis_hash = m_node.chainman->ActiveChain().Genesis()->GetBlockHash();
        max_height = m_node.chainman->ActiveChain().Height() - 2;
    }
    AddKey(wallet, coinbaseKey);

    WalletRescanReserver reserver(wallet);
    // Advance the clock on every call so that every scanned block would be
    // eligible for a progress write if save_progress were set.
    std::chrono::steady_clock::time_point fake_time;
    reserver.setNow([&] { fake_time += 60s; return fake_time; });
    reserver.reserve();

    ScanResult result = wallet.Scanner().Scan(genesis_hash, /*start_height=*/0, max_height, reserver, /*save_progress=*/false);
    BOOST_CHECK_EQUAL(result.status, ScanResult::SUCCESS);

    // With save_progress=false the scan must not touch the wallet's best
    // block record: it still points at the tip written when the descriptor
    // was added, not at any block the scan visited.
    CBlockLocator locator;
    BOOST_CHECK(WalletBatch{wallet.GetDatabase()}.ReadBestBlock(locator));
    BOOST_CHECK(!locator.IsNull());
    BOOST_CHECK_EQUAL(locator.vHave.front(), tip_hash);
}

BOOST_FIXTURE_TEST_CASE(rescan_from_time, TestChain100Setup)
{
    // Cap last block file size, and mine new block in a new block file.
    CBlockIndex* old_tip = WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain().Tip());
    WITH_LOCK(::cs_main, m_node.chainman->m_blockman.GetBlockFileInfo(old_tip->GetBlockPos().nFile)->nSize = MAX_BLOCKFILE_SIZE);
    CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
    CBlockIndex* new_tip = WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain().Tip());

    // Prune the older block file.
    int file_number;
    {
        LOCK(cs_main);
        file_number = old_tip->GetBlockPos().nFile;
        Assert(m_node.chainman)->m_blockman.PruneOneBlockFile(file_number);
    }
    m_node.chainman->m_blockman.UnlinkPrunedFiles({file_number});

    CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
    {
        LOCK(wallet.cs_wallet);
        LOCK(Assert(m_node.chainman)->GetMutex());
        wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        wallet.SetLastBlockProcessed(m_node.chainman->ActiveChain().Height(), m_node.chainman->ActiveChain().Tip()->GetBlockHash());
    }
    AddKey(wallet, coinbaseKey);
    WalletRescanReserver reserver(wallet);
    reserver.reserve();

    // Blocks before the prune point cannot be read: the returned timestamp
    // is moved past the last unreadable block, telling the caller from when
    // the rescan is actually complete.
    const int64_t genesis_time{WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Genesis()->GetBlockTime())};
    BOOST_CHECK_EQUAL(wallet.Scanner().ScanFromTime(genesis_time, reserver),
                      WITH_LOCK(::cs_main, return old_tip->GetBlockTimeMax()) + TIMESTAMP_WINDOW + 1);

    bool scan_logged{false};
    DebugLogHelper scan_check{"Rescan started from block", [&](const std::string* s) {
        if (s) scan_logged = true;
        return false;
    }};
    // A timestamp past the tip requires no scanning and is returned unchanged.
    const int64_t future_time{WITH_LOCK(::cs_main, return new_tip->GetBlockTimeMax()) + TIMESTAMP_WINDOW + 1};
    BOOST_CHECK(!scan_logged);
    BOOST_CHECK_EQUAL(wallet.Scanner().ScanFromTime(future_time, reserver), future_time);
}

BOOST_FIXTURE_TEST_CASE(scan_for_wallet_transactions_missing_filter, TestChain100Setup)
{
    // Enable the block filter index but do not sync it: no filters are
    // available, so the scan must inspect every block rather than treat
    // the missing filters as misses and skip blocks.
    BOOST_REQUIRE(InitBlockFilterIndex([&]{ return interfaces::MakeChain(m_node); }, BlockFilterType::BASIC, 1_MiB, /*f_memory=*/true));
    BlockFilterIndex& filter_index{*Assert(GetBlockFilterIndex(BlockFilterType::BASIC))};
    BOOST_REQUIRE(filter_index.Init());

    {
        CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
        uint256 genesis_hash, tip_hash;
        int tip_height;
        {
            LOCK(wallet.cs_wallet);
            LOCK(Assert(m_node.chainman)->GetMutex());
            wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
            genesis_hash = m_node.chainman->ActiveChain().Genesis()->GetBlockHash();
            tip_height = m_node.chainman->ActiveChain().Height();
            auto tip{m_node.chainman->ActiveChain().Tip()};
            tip_hash = tip->GetBlockHash();
            wallet.SetLastBlockProcessed(tip_height, tip_hash);
            BlockFilter filter;
            BOOST_REQUIRE(!filter_index.LookupFilter(tip, filter));
        }
        AddKey(wallet, coinbaseKey);
        WalletRescanReserver reserver(wallet);
        reserver.reserve();
        bool fast_scan_logged{false};
        DebugLogHelper scan_check{"fast variant using block filters", [&](const std::string* s) {
            if (s) fast_scan_logged = true;
            return false;
        }};
        ScanResult result = wallet.Scanner().Scan(genesis_hash, /*start_height=*/0, /*max_height=*/{}, reserver, /*save_progress=*/false);
        BOOST_REQUIRE(fast_scan_logged);
        BOOST_CHECK_EQUAL(result.status, ScanResult::SUCCESS);
        BOOST_CHECK(result.last_failed_block.IsNull());
        BOOST_CHECK_EQUAL(result.last_scanned_block, tip_hash);
        BOOST_CHECK_EQUAL(*result.last_scanned_height, tip_height);
        // One coinbase per block from height 1 through the tip.
        BOOST_CHECK_EQUAL(WITH_LOCK(wallet.cs_wallet, return wallet.mapWallet.size()), static_cast<size_t>(tip_height));
    }

    StopIndex(filter_index, m_node);
    BOOST_REQUIRE(DestroyBlockFilterIndex(BlockFilterType::BASIC));
}

//! Test the rescan that loading a wallet performs when the wallet is behind
//! the chain tip: it scans from the wallet's recorded best block - a
//! mid-chain start - with cs_wallet held.
BOOST_FIXTURE_TEST_CASE(scan_for_wallet_transactions_attach_chain, TestChain100Setup)
{
    // Do not wait for sqlite to flush data to disk to improve performance
    m_args.ForceSetArg("-unsafesqlitesync", "1");

    // Create a wallet owning the coinbases, and unload it at the current tip.
    WalletContext context;
    context.args = &m_args;
    context.chain = m_node.chain.get();
    auto wallet = TestCreateWallet(context);
    AddKey(*wallet, coinbaseKey);
    TestUnloadWallet(std::move(wallet));

    // Extend the chain while the wallet is not loaded.
    constexpr int NEW_BLOCKS{5};
    for (int i = 0; i < NEW_BLOCKS; ++i) {
        CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
    }

    int tip_height;
    uint256 tip_hash;
    {
        LOCK(Assert(m_node.chainman)->GetMutex());
        tip_height = m_node.chainman->ActiveChain().Height();
        tip_hash = m_node.chainman->ActiveChain().Tip()->GetBlockHash();
    }

    // Loading the wallet must rescan the extension from the recorded best
    // block and find its coinbases.
    wallet = TestLoadWallet(context);
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK_EQUAL(wallet->GetLastBlockHeight(), tip_height);
        BOOST_CHECK_EQUAL(wallet->GetLastBlockHash(), tip_hash);
        // The extension's coinbases plus the one of the recorded best block:
        // the load rescan starts mid-chain, at that block inclusive.
        BOOST_CHECK_EQUAL(wallet->mapWallet.size(), static_cast<size_t>(NEW_BLOCKS + 1));
    }
    TestUnloadWallet(std::move(wallet));
}

namespace {
class PrunedRecoveryChainProxy final : public interfaces::Chain
{
public:
    struct MatcherCall {
        int start_height{0};
        int end_height{0};
        size_t script_count{0};
    };

    explicit PrunedRecoveryChainProxy(interfaces::Chain& inner) : m_inner{inner} {}

    bool m_prune_mode{true};
    bool m_has_filter_index{true};
    bool m_in_ibd{false};
    bool m_active_chain_validated{true};
    std::optional<int> m_filter_synced_height;
    int m_pruned_below_height{std::numeric_limits<int>::max()};
    std::map<uint256, std::shared_ptr<const CBlock>> m_blocks_by_hash;
    std::map<int, BlockFilter> m_filters_by_height;
    std::vector<CTransactionRef> m_mempool_txs;
    std::vector<MatcherCall> m_matcher_calls;
    std::vector<uint256> m_fetched_hashes;
    std::function<std::unique_ptr<interfaces::BlockFetchHandle>(const uint256&, interfaces::FetchBlockCallback)> m_fetch_override;

    std::optional<int> getHeight() override { return m_inner.getHeight(); }
    uint256 getBlockHash(int height) override { return m_inner.getBlockHash(height); }
    bool haveBlockOnDisk(int height) override { return height >= m_pruned_below_height && m_inner.haveBlockOnDisk(height); }
    std::optional<int> findLocatorFork(const CBlockLocator& locator) override { return m_inner.findLocatorFork(locator); }
    bool hasBlockFilterIndex(BlockFilterType filter_type) override { return filter_type == BlockFilterType::BASIC && m_has_filter_index; }
    std::optional<bool> blockFilterMatchesAny(BlockFilterType filter_type, const uint256& block_hash, const GCSFilter::ElementSet& filter_set) override
    {
        return m_inner.blockFilterMatchesAny(filter_type, block_hash, filter_set);
    }
    std::optional<int> getBlockFilterIndexSyncedHeight(BlockFilterType filter_type) override
    {
        if (filter_type != BlockFilterType::BASIC || !m_has_filter_index) return std::nullopt;
        if (m_filter_synced_height) return m_filter_synced_height;
        return m_inner.getHeight();
    }
    std::unique_ptr<interfaces::BlockFilterMatcher> createBlockFilterMatcher(
        BlockFilterType filter_type, GCSFilter::ElementSet filter_set) override
    {
        if (filter_type != BlockFilterType::BASIC || !m_has_filter_index) return nullptr;
        class ProxyMatcher final : public interfaces::BlockFilterMatcher
        {
        public:
            ProxyMatcher(PrunedRecoveryChainProxy& parent, GCSFilter::ElementSet scripts)
                : m_parent{parent}, m_scripts{std::move(scripts)} {}

            util::Expected<interfaces::BlockFilterMatchBatch, std::string> matchRange(
                int start_height, const uint256& stop_hash, int max_blocks) override
            {
                int stop_height{-1};
                bool active{false};
                if (!m_parent.m_inner.findBlock(stop_hash, interfaces::FoundBlock().height(stop_height).inActiveChain(active)) || !active) {
                    return util::Unexpected<std::string>{"The blockchain changed during recovery. Retry wallet history recovery."};
                }
                const int end_height{static_cast<int>(std::min<int64_t>(stop_height, int64_t{start_height} + max_blocks - 1))};
                m_parent.m_matcher_calls.push_back(MatcherCall{start_height, end_height, m_scripts.size()});

                interfaces::BlockFilterMatchBatch batch;
                batch.last_height = end_height;
                for (int h{start_height}; h <= end_height; ++h) {
                    const auto it{m_parent.m_filters_by_height.find(h)};
                    if (it != m_parent.m_filters_by_height.end() && it->second.GetFilter().MatchAny(m_scripts)) {
                        batch.matches.push_back(interfaces::BlockRef{m_parent.m_inner.getBlockHash(h), h});
                    }
                }
                return batch;
            }

        private:
            PrunedRecoveryChainProxy& m_parent;
            GCSFilter::ElementSet m_scripts;
        };
        return std::make_unique<ProxyMatcher>(*this, std::move(filter_set));
    }
    std::unique_ptr<interfaces::BlockFetchHandle> fetchHistoricalBlock(
        const uint256& hash, interfaces::FetchBlockCallback on_done) override
    {
        m_fetched_hashes.push_back(hash);
        if (m_fetch_override) {
            return m_fetch_override(hash, std::move(on_done));
        }
        class NoopHandle final : public interfaces::BlockFetchHandle {
        public:
            void cancel() override {}
        };
        const auto it{m_blocks_by_hash.find(hash)};
        if (it != m_blocks_by_hash.end()) {
            on_done(it->second);
            return std::make_unique<NoopHandle>();
        }
        auto block{std::make_shared<CBlock>()};
        if (m_inner.findBlock(hash, interfaces::FoundBlock().data(*block)) && !block->IsNull()) {
            on_done(std::shared_ptr<const CBlock>{std::move(block)});
            return std::make_unique<NoopHandle>();
        }
        on_done(util::Unexpected<interfaces::BlockFetchError>{interfaces::BlockFetchError::NotFoundOnActiveChain});
        return std::make_unique<NoopHandle>();
    }

    bool findBlock(const uint256& hash, const interfaces::FoundBlock& block) override { return m_inner.findBlock(hash, block); }
    bool findFirstBlockWithTimeAndHeight(int64_t min_time, int min_height, const interfaces::FoundBlock& block) override { return m_inner.findFirstBlockWithTimeAndHeight(min_time, min_height, block); }
    bool findAncestorByHeight(const uint256& block_hash, int ancestor_height, const interfaces::FoundBlock& ancestor_out) override { return m_inner.findAncestorByHeight(block_hash, ancestor_height, ancestor_out); }
    bool findAncestorByHash(const uint256& block_hash, const uint256& ancestor_hash, const interfaces::FoundBlock& ancestor_out) override { return m_inner.findAncestorByHash(block_hash, ancestor_hash, ancestor_out); }
    bool findCommonAncestor(const uint256& block_hash1, const uint256& block_hash2, const interfaces::FoundBlock& ancestor_out, const interfaces::FoundBlock& block1_out, const interfaces::FoundBlock& block2_out) override { return m_inner.findCommonAncestor(block_hash1, block_hash2, ancestor_out, block1_out, block2_out); }
    void findCoins(std::map<COutPoint, Coin>& coins) override { m_inner.findCoins(coins); }
    double guessVerificationProgress(const uint256& block_hash) override { return m_inner.guessVerificationProgress(block_hash); }
    bool hasBlocks(const uint256& block_hash, int min_height, std::optional<int> max_height) override { return m_inner.hasBlocks(block_hash, min_height, max_height); }
    RBFTransactionState isRBFOptIn(const CTransaction& tx) override { return m_inner.isRBFOptIn(tx); }
    bool isInMempool(const Txid& txid) override
    {
        for (const auto& tx : m_mempool_txs) {
            if (tx->GetHash() == txid) return true;
        }
        return m_inner.isInMempool(txid);
    }
    bool hasDescendantsInMempool(const Txid& txid) override { return m_inner.hasDescendantsInMempool(txid); }
    bool broadcastTransaction(const CTransactionRef& tx, const CAmount& max_tx_fee, const CFeeRate& max_tx_fee_rate, node::TxBroadcast broadcast_method, std::string& err_string) override { return m_inner.broadcastTransaction(tx, max_tx_fee, max_tx_fee_rate, broadcast_method, err_string); }
    void getTransactionAncestry(const Txid& txid, size_t& ancestors, size_t& cluster_count, size_t* ancestorsize, CAmount* ancestorfees) override { m_inner.getTransactionAncestry(txid, ancestors, cluster_count, ancestorsize, ancestorfees); }
    std::map<COutPoint, CAmount> calculateIndividualBumpFees(const std::vector<COutPoint>& outpoints, const CFeeRate& target_feerate) override { return m_inner.calculateIndividualBumpFees(outpoints, target_feerate); }
    std::optional<CAmount> calculateCombinedBumpFee(const std::vector<COutPoint>& outpoints, const CFeeRate& target_feerate) override { return m_inner.calculateCombinedBumpFee(outpoints, target_feerate); }
    void getPackageLimits(unsigned int& limit_ancestor_count, unsigned int& limit_descendant_count) override { m_inner.getPackageLimits(limit_ancestor_count, limit_descendant_count); }
    util::Result<void> checkChainLimits(const CTransactionRef& tx) override { return m_inner.checkChainLimits(tx); }
    util::Expected<FeeRateEstimation, FeeRateEstimationError> getFeeRateEstimate(int num_blocks, bool conservative) const override { return m_inner.getFeeRateEstimate(num_blocks, conservative); }
    unsigned int maximumFeeEstimationTargetBlocks() const override { return m_inner.maximumFeeEstimationTargetBlocks(); }
    CFeeRate mempoolMinFee() override { return m_inner.mempoolMinFee(); }
    CFeeRate relayMinFee() override { return m_inner.relayMinFee(); }
    CFeeRate relayIncrementalFee() override { return m_inner.relayIncrementalFee(); }
    CFeeRate relayDustFee() override { return m_inner.relayDustFee(); }
    bool isPruneMode() override { return m_prune_mode; }
    bool havePruned() override { return m_prune_mode; }
    std::optional<int> getPruneHeight() override { return m_prune_mode ? std::optional<int>{m_pruned_below_height} : std::nullopt; }
    bool isReadyToBroadcast() override { return m_inner.isReadyToBroadcast(); }
    bool isInitialBlockDownload() override { return m_in_ibd; }
    bool shutdownRequested() override { return m_inner.shutdownRequested(); }
    void initMessage(const std::string& message) override { m_inner.initMessage(message); }
    void initWarning(const bilingual_str& message) override { m_inner.initWarning(message); }
    void initError(const bilingual_str& message) override { m_inner.initError(message); }
    void showProgress(const std::string& title, int progress, bool resume_possible) override { m_inner.showProgress(title, progress, resume_possible); }
    std::unique_ptr<interfaces::Handler> handleNotifications(std::shared_ptr<Notifications> notifications) override { return m_inner.handleNotifications(std::move(notifications)); }
    void waitForNotificationsIfTipChanged(const uint256& old_tip) override { m_inner.waitForNotificationsIfTipChanged(old_tip); }
    void waitForNotifications() override { m_inner.waitForNotifications(); }
    std::unique_ptr<interfaces::Handler> handleRpc(const CRPCCommand& command) override { return m_inner.handleRpc(command); }
    bool rpcEnableDeprecated(const std::string& method) override { return m_inner.rpcEnableDeprecated(method); }
    common::SettingsValue getSetting(const std::string& arg) override { return m_inner.getSetting(arg); }
    std::vector<common::SettingsValue> getSettingsList(const std::string& arg) override { return m_inner.getSettingsList(arg); }
    common::SettingsValue getRwSetting(const std::string& name) override { return m_inner.getRwSetting(name); }
    bool updateRwSetting(const std::string& name, const interfaces::SettingsUpdate& update_function) override { return m_inner.updateRwSetting(name, update_function); }
    bool overwriteRwSetting(const std::string& name, common::SettingsValue value, interfaces::SettingsAction action) override { return m_inner.overwriteRwSetting(name, std::move(value), action); }
    bool deleteRwSettings(const std::string& name, interfaces::SettingsAction action) override { return m_inner.deleteRwSettings(name, action); }
    void requestMempoolTransactions(Notifications& notifications) override
    {
        for (const auto& tx : m_mempool_txs) {
            notifications.transactionAddedToMempool(tx);
        }
        m_inner.requestMempoolTransactions(notifications);
    }
    bool hasAssumedValidChain() override { return m_inner.hasAssumedValidChain(); }
    bool isActiveChainValidated() override { return m_active_chain_validated; }

private:
    interfaces::Chain& m_inner;
};

DescriptorScriptPubKeyMan* ImportTestRangedDescriptor(CWallet& wallet, int64_t birth_timestamp, int32_t range_end)
{
    CExtKey ext_key;
    std::array<std::byte, 32> seed{};
    seed[0] = std::byte{0x42};
    ext_key.SetSeed(seed);
    const std::string desc_body{"wpkh(" + EncodeExtPubKey(ext_key.Neuter()) + "/0/*)"};
    const std::string desc{desc_body + "#" + GetDescriptorChecksum(desc_body)};

    std::vector<ImportDescriptorRequest> reqs{ImportDescriptorRequest{
        .descriptor = desc,
        .label = {},
        .timestamp = birth_timestamp,
        .active = true,
        .internal = false,
        .range = std::pair<int64_t, int64_t>{0, range_end},
        .next_index = 0,
    }};
    const auto results{ProcessDescriptorsImport(wallet, reqs)};
    BOOST_REQUIRE_EQUAL(results.size(), 1U);
    BOOST_REQUIRE(!results[0].has_error());

    LOCK(wallet.cs_wallet);
    for (ScriptPubKeyMan* spkm : wallet.GetAllScriptPubKeyMans()) {
        if (auto* desc_spkm = dynamic_cast<DescriptorScriptPubKeyMan*>(spkm)) {
            return desc_spkm;
        }
    }
    return nullptr;
}

CScript DeriveScriptAtIndex(const DescriptorScriptPubKeyMan& desc_spkm, int32_t index)
{
    LOCK(desc_spkm.cs_desc_man);
    const auto scripts{desc_spkm.GetScriptPubKeys(index)};
    // Get the exact script at `index` by expanding the descriptor directly.
    FlatSigningProvider out_keys;
    std::vector<CScript> out_scripts;
    const auto wdesc{desc_spkm.GetWalletDescriptor()};
    BOOST_REQUIRE(wdesc.descriptor->ExpandFromCache(index, wdesc.cache, out_scripts, out_keys));
    BOOST_REQUIRE_EQUAL(out_scripts.size(), 1U);
    return out_scripts.front();
}

void RegisterBlockWithFilter(PrunedRecoveryChainProxy& proxy, int height, const std::shared_ptr<CBlock>& block, const CBlockUndo& undo)
{
    const uint256 hash{proxy.getBlockHash(height)};
    proxy.m_blocks_by_hash[hash] = block;
    proxy.m_filters_by_height.insert_or_assign(height, BlockFilter{BlockFilterType::BASIC, *block, undo});
}
} // namespace

BOOST_FIXTURE_TEST_CASE(pruned_recovery_receive_no_change_spend_mempool_birth_time_and_bestblock, TestChain100Setup)
{
    PrunedRecoveryChainProxy proxy{*Assert(m_node.chain)};
    const int tip_height{*Assert(proxy.getHeight())};
    const uint256 tip_hash{proxy.getBlockHash(tip_height)};

    CWallet wallet(&proxy, "pruned_poc", CreateMockableWalletDatabase());
    {
        LOCK(wallet.cs_wallet);
        wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS | WALLET_FLAG_DISABLE_PRIVATE_KEYS);
        wallet.SetLastBlockProcessed(tip_height, tip_hash);
    }

    // Import descriptor with a future birth timestamp (simulating timestamp="now" on a pruned node).
    const int64_t future_birth_time{GetTime() + 86400};
    auto* desc_spkm{ImportTestRangedDescriptor(wallet, future_birth_time, /*range_end=*/4)};
    BOOST_REQUIRE(desc_spkm != nullptr);

    const CScript recv_script{DeriveScriptAtIndex(*desc_spkm, 0)};
    const CScript mempool_script{DeriveScriptAtIndex(*desc_spkm, 1)};
    CKey external_key;
    external_key.MakeNewKey(true);
    const CScript external_script{GetScriptForDestination(WitnessV0KeyHash{external_key.GetPubKey()})};

    // Synthesize historical receive at height 10 and no-change spend at height 20 (both "pruned").
    CMutableTransaction recv_mtx;
    recv_mtx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
    recv_mtx.vout.emplace_back(1 * COIN, recv_script);
    const CTransactionRef recv_tx{MakeTransactionRef(recv_mtx)};

    CMutableTransaction spend_mtx;
    spend_mtx.vin.emplace_back(COutPoint{recv_tx->GetHash(), 0});
    spend_mtx.vout.emplace_back(1 * COIN - 1000, external_script);
    const CTransactionRef spend_tx{MakeTransactionRef(spend_mtx)};

    CMutableTransaction mempool_mtx;
    mempool_mtx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{2}), 0});
    mempool_mtx.vout.emplace_back(COIN / 4, mempool_script);
    const CTransactionRef mempool_tx{MakeTransactionRef(mempool_mtx)};
    proxy.m_mempool_txs.push_back(mempool_tx);

    auto make_block_with_tx = [](const CTransactionRef& tx) {
        auto blk{std::make_shared<CBlock>()};
        blk->nBits = 1;
        CMutableTransaction cb;
        cb.vout.emplace_back(50 * COIN, CScript() << OP_TRUE);
        blk->vtx.push_back(MakeTransactionRef(cb));
        blk->vtx.push_back(tx);
        return blk;
    };

    {
        CBlockUndo empty_undo;
        empty_undo.vtxundo.emplace_back();
        RegisterBlockWithFilter(proxy, 10, make_block_with_tx(recv_tx), empty_undo);
    }
    {
        CBlockUndo spend_undo;
        spend_undo.vtxundo.emplace_back();
        spend_undo.vtxundo.back().vprevout.emplace_back(CTxOut{1 * COIN, recv_script}, /*nHeightIn=*/10, /*fCoinBaseIn=*/false);
        RegisterBlockWithFilter(proxy, 20, make_block_with_tx(spend_tx), spend_undo);
    }

    // Record wallet BESTBLOCK before recovery (must not move backwards!).
    CBlockLocator best_before;
    BOOST_REQUIRE(WalletBatch{wallet.GetDatabase()}.ReadBestBlock(best_before));
    BOOST_REQUIRE(!best_before.IsNull());

    interfaces::HistoryRecoveryProgress final_progress;
    const auto res{wallet.Scanner().RecoverPrunedHistory([&](const interfaces::HistoryRecoveryProgress& p) {
        final_progress = p;
    })};

    BOOST_CHECK(res.outcome == interfaces::HistoryRecoveryOutcome::Complete);
    BOOST_CHECK_EQUAL(final_progress.matched_blocks, 2);
    BOOST_CHECK_EQUAL(final_progress.downloaded_blocks, 2);
    BOOST_CHECK_EQUAL(final_progress.rescanned_blocks, 2);

    {
        LOCK(wallet.cs_wallet);
        BOOST_CHECK(wallet.mapWallet.contains(recv_tx->GetHash()));
        BOOST_CHECK(wallet.mapWallet.contains(spend_tx->GetHash()));
        BOOST_CHECK(wallet.mapWallet.contains(mempool_tx->GetHash()));
    }
    const auto balances{GetBalance(wallet)};
    BOOST_CHECK_EQUAL(balances.m_mine_trusted, 0);
    BOOST_CHECK_EQUAL(balances.m_mine_untrusted_pending, COIN / 4);

    // Verify BESTBLOCK was preserved (save_progress = false).
    CBlockLocator best_after;
    BOOST_REQUIRE(WalletBatch{wallet.GetDatabase()}.ReadBestBlock(best_after));
    BOOST_CHECK(best_after.vHave == best_before.vHave);

    // Verify persisted v2 per-descriptor checkpoint.
    HistoryRecoveryCheckpoint cp;
    BOOST_REQUIRE(WalletBatch{wallet.GetDatabase()}.ReadHistoryRecoveryCheckpoint(cp));
    BOOST_CHECK_EQUAL(cp.version, HistoryRecoveryCheckpoint::CURRENT_VERSION);
    BOOST_CHECK_EQUAL(cp.height, tip_height);
    BOOST_CHECK_EQUAL(cp.block_hash, tip_hash);
    BOOST_REQUIRE_EQUAL(cp.managers.size(), 1U);
    BOOST_CHECK_EQUAL(cp.managers.front().spkm_id, desc_spkm->GetID());
    BOOST_CHECK_EQUAL(cp.managers.front().range_end, desc_spkm->GetEndRange());
}

BOOST_FIXTURE_TEST_CASE(pruned_recovery_per_descriptor_checkpoint_keypool_delta_and_reorg, TestChain100Setup)
{
    PrunedRecoveryChainProxy proxy{*Assert(m_node.chain)};
    const int tip_height{*Assert(proxy.getHeight())};
    const uint256 tip_hash{proxy.getBlockHash(tip_height)};

    CWallet wallet(&proxy, "pruned_delta", CreateMockableWalletDatabase());
    {
        LOCK(wallet.cs_wallet);
        wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS | WALLET_FLAG_DISABLE_PRIVATE_KEYS);
        wallet.SetLastBlockProcessed(tip_height, tip_hash);
    }

    auto* desc_spkm{ImportTestRangedDescriptor(wallet, GetTime(), /*range_end=*/4)};
    BOOST_REQUIRE(desc_spkm != nullptr);
    const int32_t initial_range_end{desc_spkm->GetEndRange()};
    BOOST_REQUIRE_GE(initial_range_end, 5);

    // Put an initial receive at height 15 for index 0.
    CMutableTransaction recv0_mtx;
    recv0_mtx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{10}), 0});
    recv0_mtx.vout.emplace_back(1 * COIN, DeriveScriptAtIndex(*desc_spkm, 0));
    const CTransactionRef recv0_tx{MakeTransactionRef(recv0_mtx)};
    {
        auto blk{std::make_shared<CBlock>()};
        blk->nBits = 1;
        CMutableTransaction cb;
        cb.vout.emplace_back(50 * COIN, CScript() << OP_TRUE);
        blk->vtx.push_back(MakeTransactionRef(cb));
        blk->vtx.push_back(recv0_tx);
        CBlockUndo undo;
        undo.vtxundo.emplace_back();
        RegisterBlockWithFilter(proxy, 15, blk, undo);
    }

    // Pass 1: full scan from 0..tip.
    const auto res1{wallet.Scanner().RecoverPrunedHistory({})};
    BOOST_REQUIRE(res1.outcome == interfaces::HistoryRecoveryOutcome::Complete);
    BOOST_CHECK_EQUAL(proxy.m_fetched_hashes.size(), 1U);

    // Pass 2: unchanged wallet & tip -> 0 blocks scanned, 0 fetches!
    proxy.m_matcher_calls.clear();
    proxy.m_fetched_hashes.clear();
    interfaces::HistoryRecoveryProgress prog2;
    const auto res2{wallet.Scanner().RecoverPrunedHistory([&](const auto& p) { prog2 = p; })};
    BOOST_REQUIRE(res2.outcome == interfaces::HistoryRecoveryOutcome::Complete);
    BOOST_CHECK_EQUAL(prog2.scanned_blocks, 0);
    BOOST_CHECK(proxy.m_matcher_calls.empty());
    BOOST_CHECK(proxy.m_fetched_hashes.empty());

    // Expand keypool by 5 new scripts beyond post-Pass-1 range_end and place a historical receive in that delta range.
    const int32_t range_before_topup{desc_spkm->GetEndRange()};
    {
        LOCK(wallet.cs_wallet);
        BOOST_REQUIRE(desc_spkm->TopUp(range_before_topup + 5));
    }
    const int32_t expanded_range_end{desc_spkm->GetEndRange()};
    BOOST_REQUIRE_GT(expanded_range_end, range_before_topup);
    const size_t expected_delta_count{static_cast<size_t>(expanded_range_end - range_before_topup)};

    CMutableTransaction recv_delta_mtx;
    recv_delta_mtx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{11}), 0});
    recv_delta_mtx.vout.emplace_back(2 * COIN, DeriveScriptAtIndex(*desc_spkm, range_before_topup + 1));
    const CTransactionRef recv_delta_tx{MakeTransactionRef(recv_delta_mtx)};
    {
        auto blk{std::make_shared<CBlock>()};
        blk->nBits = 1;
        CMutableTransaction cb;
        cb.vout.emplace_back(50 * COIN, CScript() << OP_TRUE);
        blk->vtx.push_back(MakeTransactionRef(cb));
        blk->vtx.push_back(recv_delta_tx);
        CBlockUndo undo;
        undo.vtxundo.emplace_back();
        RegisterBlockWithFilter(proxy, 30, blk, undo);
    }

    proxy.m_matcher_calls.clear();
    proxy.m_fetched_hashes.clear();
    const auto res3{wallet.Scanner().RecoverPrunedHistory({})};
    BOOST_REQUIRE(res3.outcome == interfaces::HistoryRecoveryOutcome::Complete);
    // Only the newly derived delta scripts were matched (NOT the already-covered [0..range_before_topup-1] set)!
    BOOST_REQUIRE(!proxy.m_matcher_calls.empty());
    BOOST_CHECK_EQUAL(proxy.m_matcher_calls.front().script_count, expected_delta_count);
    // Only height 30 was fetched (height 15 matching old index 0 was NOT refetched!).
    BOOST_REQUIRE_EQUAL(proxy.m_fetched_hashes.size(), 1U);
    BOOST_CHECK_EQUAL(proxy.m_fetched_hashes.front(), proxy.getBlockHash(30));
    BOOST_CHECK_EQUAL(GetBalance(wallet).m_mine_trusted, 3 * COIN);

    // Simulate a reorg invalidating the persisted checkpoint block_hash -> full rescan of ALL scripts!
    const int32_t range_after_pass3{desc_spkm->GetEndRange()};
    {
        HistoryRecoveryCheckpoint cp;
        BOOST_REQUIRE(WalletBatch{wallet.GetDatabase()}.ReadHistoryRecoveryCheckpoint(cp));
        cp.block_hash = uint256::ONE;
        BOOST_REQUIRE(WalletBatch{wallet.GetDatabase()}.WriteHistoryRecoveryCheckpoint(cp));
    }
    proxy.m_matcher_calls.clear();
    proxy.m_fetched_hashes.clear();
    const auto res4{wallet.Scanner().RecoverPrunedHistory({})};
    BOOST_REQUIRE(res4.outcome == interfaces::HistoryRecoveryOutcome::Complete);
    BOOST_REQUIRE(!proxy.m_matcher_calls.empty());
    BOOST_CHECK_EQUAL(proxy.m_matcher_calls.front().script_count, static_cast<size_t>(range_after_pass3));
    BOOST_CHECK_EQUAL(proxy.m_fetched_hashes.size(), 2U);
}

BOOST_FIXTURE_TEST_CASE(pruned_recovery_abort_mid_fetch_lock_policy_and_retry, TestChain100Setup)
{
    PrunedRecoveryChainProxy proxy{*Assert(m_node.chain)};
    const int tip_height{*Assert(proxy.getHeight())};
    const uint256 tip_hash{proxy.getBlockHash(tip_height)};

    CWallet wallet(&proxy, "pruned_abort", CreateMockableWalletDatabase());
    {
        LOCK(wallet.cs_wallet);
        wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS | WALLET_FLAG_DISABLE_PRIVATE_KEYS);
        wallet.SetLastBlockProcessed(tip_height, tip_hash);
    }
    auto* desc_spkm{ImportTestRangedDescriptor(wallet, GetTime(), /*range_end=*/4)};
    BOOST_REQUIRE(desc_spkm != nullptr);

    CMutableTransaction recv_mtx;
    recv_mtx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{20}), 0});
    recv_mtx.vout.emplace_back(1 * COIN, DeriveScriptAtIndex(*desc_spkm, 0));
    const CTransactionRef recv_tx{MakeTransactionRef(recv_mtx)};
    {
        auto blk{std::make_shared<CBlock>()};
        blk->nBits = 1;
        CMutableTransaction cb;
        cb.vout.emplace_back(50 * COIN, CScript() << OP_TRUE);
        blk->vtx.push_back(MakeTransactionRef(cb));
        blk->vtx.push_back(recv_tx);
        CBlockUndo undo;
        undo.vtxundo.emplace_back();
        RegisterBlockWithFilter(proxy, 12, blk, undo);
    }

    std::mutex sync_mu;
    std::condition_variable sync_cv;
    bool fetch_started{false};
    std::atomic<bool> handle_cancelled{false};

    proxy.m_fetch_override = [&](const uint256&, interfaces::FetchBlockCallback on_done) {
        class BlockingHandle final : public interfaces::BlockFetchHandle
        {
        public:
            BlockingHandle(interfaces::FetchBlockCallback cb, std::atomic<bool>& flag)
                : m_cb{std::move(cb)}, m_flag{flag} {}
            void cancel() override
            {
                if (!m_flag.exchange(true) && m_cb) {
                    m_cb(util::Unexpected<interfaces::BlockFetchError>{interfaces::BlockFetchError::Cancelled});
                }
            }
        private:
            interfaces::FetchBlockCallback m_cb;
            std::atomic<bool>& m_flag;
        };
        {
            std::lock_guard<std::mutex> lock(sync_mu);
            fetch_started = true;
        }
        sync_cv.notify_all();
        return std::make_unique<BlockingHandle>(std::move(on_done), handle_cancelled);
    };

    interfaces::HistoryRecoveryResult abort_result;
    std::thread worker([&] {
        abort_result = wallet.Scanner().RecoverPrunedHistory({});
    });

    {
        std::unique_lock<std::mutex> lock(sync_mu);
        BOOST_REQUIRE(sync_cv.wait_for(lock, std::chrono::seconds{5}, [&] { return fetch_started; }));
    }

    // WalletRescanReserver must be held, while cs_wallet MUST NOT be held during network wait!
    BOOST_CHECK(wallet.Scanner().IsScanning());
    {
        TRY_LOCK(wallet.cs_wallet, wallet_lock);
        BOOST_CHECK(bool{wallet_lock});
    }

    wallet.Scanner().Abort();
    worker.join();

    BOOST_CHECK(handle_cancelled.load());
    BOOST_CHECK(abort_result.outcome == interfaces::HistoryRecoveryOutcome::Cancelled);
    BOOST_CHECK(!wallet.Scanner().IsScanning());

    // Subsequent retry must succeed (m_abort must not poison retries).
    proxy.m_fetch_override = nullptr;
    const auto retry_result{wallet.Scanner().RecoverPrunedHistory({})};
    BOOST_CHECK(retry_result.outcome == interfaces::HistoryRecoveryOutcome::Complete);
    BOOST_CHECK_EQUAL(GetBalance(wallet).m_mine_trusted, 1 * COIN);
}

BOOST_FIXTURE_TEST_CASE(pruned_recovery_precondition_states, TestChain100Setup)
{
    PrunedRecoveryChainProxy proxy{*Assert(m_node.chain)};
    const int tip_height{*Assert(proxy.getHeight())};
    const uint256 tip_hash{proxy.getBlockHash(tip_height)};

    CWallet wallet(&proxy, "pruned_preconditions", CreateMockableWalletDatabase());
    {
        LOCK(wallet.cs_wallet);
        wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        wallet.SetLastBlockProcessed(tip_height, tip_hash);
    }

    // 1) Not pruned -> Disabled.
    proxy.m_prune_mode = false;
    BOOST_CHECK(wallet.Scanner().RecoverPrunedHistory({}).outcome == interfaces::HistoryRecoveryOutcome::Disabled);
    proxy.m_prune_mode = true;

    // 2) No basic block filter index -> Disabled.
    proxy.m_has_filter_index = false;
    BOOST_CHECK(wallet.Scanner().RecoverPrunedHistory({}).outcome == interfaces::HistoryRecoveryOutcome::Disabled);
    proxy.m_has_filter_index = true;

    // 3) IBD -> Retry (WaitingForNode).
    proxy.m_in_ibd = true;
    interfaces::HistoryRecoveryProgress last;
    auto res{wallet.Scanner().RecoverPrunedHistory([&](const auto& p) { last = p; })};
    BOOST_CHECK(res.outcome == interfaces::HistoryRecoveryOutcome::Retry);
    BOOST_CHECK(last.phase == interfaces::HistoryRecoveryPhase::WaitingForNode);
    proxy.m_in_ibd = false;

    // 4) Unvalidated active chainstate (AssumeUTXO) -> Retry (WaitingForNode).
    proxy.m_active_chain_validated = false;
    res = wallet.Scanner().RecoverPrunedHistory([&](const auto& p) { last = p; });
    BOOST_CHECK(res.outcome == interfaces::HistoryRecoveryOutcome::Retry);
    BOOST_CHECK(last.phase == interfaces::HistoryRecoveryPhase::WaitingForNode);
    proxy.m_active_chain_validated = true;

    // 5) Filters behind tip -> Retry (WaitingForFilters).
    proxy.m_filter_synced_height = tip_height - 5;
    res = wallet.Scanner().RecoverPrunedHistory([&](const auto& p) { last = p; });
    BOOST_CHECK(res.outcome == interfaces::HistoryRecoveryOutcome::Retry);
    BOOST_CHECK(last.phase == interfaces::HistoryRecoveryPhase::WaitingForFilters);
    proxy.m_filter_synced_height = std::nullopt;

    // 6) Encrypted + locked wallet -> Retry (WaitingForWallet, needs_unlock = true).
    BOOST_REQUIRE(wallet.EncryptWallet("secret"));
    BOOST_REQUIRE(wallet.IsLocked());
    res = wallet.Scanner().RecoverPrunedHistory([&](const auto& p) { last = p; });
    BOOST_CHECK(res.outcome == interfaces::HistoryRecoveryOutcome::Retry);
    BOOST_CHECK(last.phase == interfaces::HistoryRecoveryPhase::WaitingForWallet);
    BOOST_CHECK(last.needs_unlock);
}

BOOST_FIXTURE_TEST_CASE(pruned_recovery_wallet_controller_lifecycle, TestChain100Setup)
{
    PrunedRecoveryChainProxy proxy{*Assert(m_node.chain)};
    const int tip_height{*Assert(proxy.getHeight())};
    const uint256 tip_hash{proxy.getBlockHash(tip_height)};

    CWallet wallet(&proxy, "pruned_controller", CreateMockableWalletDatabase());
    {
        LOCK(wallet.cs_wallet);
        wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        wallet.SetupDescriptorScriptPubKeyMans();
        wallet.SetLastBlockProcessed(tip_height, tip_hash);
    }
    const SecureString passphrase{"controller-pass"};
    BOOST_REQUIRE(wallet.EncryptWallet(passphrase));
    BOOST_REQUIRE(wallet.IsLocked());

    // Start in IBD so the controller enters WaitingForNode first.
    proxy.m_in_ibd = true;
    wallet.HistoryRecovery().SetRetryIntervalForTesting(std::chrono::milliseconds{5000});

    std::mutex state_mu;
    std::condition_variable state_cv;
    interfaces::HistoryRecoveryState latest = wallet.HistoryRecovery().GetState();
    BOOST_CHECK(!latest.started);
    BOOST_CHECK(!latest.incomplete);
    BOOST_CHECK(latest.phase == interfaces::HistoryRecoveryPhase::Disabled);

    auto conn = wallet.HistoryRecovery().NotifyStateChanged.connect([&](const interfaces::HistoryRecoveryState& state) {
        {
            std::lock_guard<std::mutex> lock(state_mu);
            latest = state;
        }
        state_cv.notify_all();
    });

    auto wait_state = [&](auto pred) {
        std::unique_lock<std::mutex> lock(state_mu);
        return state_cv.wait_for(lock, std::chrono::seconds{5}, [&] { return pred(latest); });
    };

    // 1) Start() enters WaitingForNode and stays incomplete.
    wallet.HistoryRecovery().Start();
    BOOST_REQUIRE(wait_state([](const auto& s) {
        return s.phase == interfaces::HistoryRecoveryPhase::WaitingForNode && !s.active && s.incomplete;
    }));

    // 2) Clearing IBD + updatedBlockTip() wakes the controller immediately (well before 5s timer)
    //    and advances into locked WaitingForWallet (needs_unlock = true).
    proxy.m_in_ibd = false;
    wallet.updatedBlockTip();
    BOOST_REQUIRE(wait_state([](const auto& s) {
        return s.phase == interfaces::HistoryRecoveryPhase::WaitingForWallet && s.needs_unlock && !s.active;
    }));

    // 3) Cancel() while waiting transitions immediately to Cancelled and keeps incomplete = true.
    wallet.HistoryRecovery().Cancel();
    BOOST_REQUIRE(wait_state([](const auto& s) {
        return s.phase == interfaces::HistoryRecoveryPhase::Cancelled && !s.active && s.incomplete;
    }));

    // 4) Retry() returns to locked WaitingForWallet, then Unlock() wakes immediately and finishes Complete.
    wallet.HistoryRecovery().Retry();
    BOOST_REQUIRE(wait_state([](const auto& s) {
        return s.phase == interfaces::HistoryRecoveryPhase::WaitingForWallet && s.needs_unlock && !s.active;
    }));

    BOOST_REQUIRE(wallet.Unlock(passphrase).has_value());
    BOOST_REQUIRE(wait_state([](const auto& s) {
        return s.phase == interfaces::HistoryRecoveryPhase::Complete && !s.active && !s.incomplete;
    }));
    BOOST_CHECK(!wallet.HistoryRecovery().GetState().incomplete);

    // 5) Stop() while blocked in an active historical fetch aborts and joins cleanly.
    CWallet stop_wallet(&proxy, "pruned_controller_stop", CreateMockableWalletDatabase());
    {
        LOCK(stop_wallet.cs_wallet);
        stop_wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS | WALLET_FLAG_DISABLE_PRIVATE_KEYS);
        stop_wallet.SetLastBlockProcessed(tip_height, tip_hash);
    }
    auto* desc_spkm{ImportTestRangedDescriptor(stop_wallet, GetTime(), /*range_end=*/4)};
    BOOST_REQUIRE(desc_spkm != nullptr);
    CMutableTransaction recv_mtx;
    recv_mtx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{99}), 0});
    recv_mtx.vout.emplace_back(1 * COIN, DeriveScriptAtIndex(*desc_spkm, 0));
    {
        auto blk{std::make_shared<CBlock>()};
        blk->nBits = 1;
        CMutableTransaction cb;
        cb.vout.emplace_back(50 * COIN, CScript() << OP_TRUE);
        blk->vtx.push_back(MakeTransactionRef(cb));
        blk->vtx.push_back(MakeTransactionRef(recv_mtx));
        CBlockUndo undo;
        undo.vtxundo.emplace_back();
        RegisterBlockWithFilter(proxy, 14, blk, undo);
    }

    std::mutex fetch_mu;
    std::condition_variable fetch_cv;
    bool fetch_started{false};
    std::atomic<bool> handle_cancelled{false};
    proxy.m_fetch_override = [&](const uint256&, interfaces::FetchBlockCallback on_done) {
        class BlockingHandle final : public interfaces::BlockFetchHandle
        {
        public:
            BlockingHandle(interfaces::FetchBlockCallback cb, std::atomic<bool>& flag)
                : m_cb{std::move(cb)}, m_flag{flag} {}
            void cancel() override
            {
                if (!m_flag.exchange(true) && m_cb) {
                    m_cb(util::Unexpected<interfaces::BlockFetchError>{interfaces::BlockFetchError::Cancelled});
                }
            }
        private:
            interfaces::FetchBlockCallback m_cb;
            std::atomic<bool>& m_flag;
        };
        {
            std::lock_guard<std::mutex> lock(fetch_mu);
            fetch_started = true;
        }
        fetch_cv.notify_all();
        return std::make_unique<BlockingHandle>(std::move(on_done), handle_cancelled);
    };

    stop_wallet.HistoryRecovery().Start();
    {
        std::unique_lock<std::mutex> lock(fetch_mu);
        BOOST_REQUIRE(fetch_cv.wait_for(lock, std::chrono::seconds{5}, [&] { return fetch_started; }));
    }

    stop_wallet.HistoryRecovery().Stop();
    BOOST_CHECK(handle_cancelled.load());
    BOOST_CHECK(!stop_wallet.Scanner().IsScanning());
    conn.disconnect();
}

BOOST_AUTO_TEST_SUITE_END()

} // namespace wallet
