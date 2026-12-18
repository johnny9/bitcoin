// Copyright (c) 2024-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <chainparams.h>
#include <consensus/merkle.h>
#include <consensus/params.h>
#include <net_processing.h>
#include <netmessagemaker.h>
#include <node/block_template_manager.h>
#include <node/blockstorage.h>
#include <node/miner.h>
#include <pow.h>
#include <primitives/block.h>
#include <protocol.h>
#include <sync.h>
#include <test/util/common.h>
#include <test/util/net.h>
#include <test/util/setup_common.h>
#include <test/util/time.h>
#include <util/byte_units.h>
#include <util/check.h>
#include <validation.h>
#include <validationinterface.h>

#include <boost/test/unit_test.hpp>

#include <atomic>
#include <cstdint>
#include <memory>
#include <optional>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(peerman_tests, RegTestingSetup)

/** Window, in blocks, for connecting to NODE_NETWORK_LIMITED peers */
static constexpr int64_t NODE_NETWORK_LIMITED_ALLOW_CONN_BLOCKS = 144;

static void mineBlock(node::NodeContext& node, FakeNodeClock& clock, std::chrono::seconds block_time)
{
    auto curr_time = GetTime<std::chrono::seconds>();
    clock.set(block_time); // update time so the block is created with it
    auto& block_template_manager{*Assert(node.block_template_manager)};
    auto block_template{block_template_manager.CreateNewTemplate({})};
    BOOST_REQUIRE(block_template);
    CBlock block{block_template->block};
    while (!CheckProofOfWork(block.GetHash(), block.nBits, node.chainman->GetConsensus())) ++block.nNonce;
    block.fChecked = true; // little speedup
    clock.set(curr_time); // process block at current time
    Assert(node.chainman->ProcessNewBlock(std::make_shared<const CBlock>(block), /*force_processing=*/true, /*min_pow_checked=*/true, nullptr));
    node.validation_signals->SyncWithValidationInterfaceQueue(); // drain events queue
}

// Verifying when network-limited peer connections are desirable based on the node's proximity to the tip
BOOST_AUTO_TEST_CASE(connections_desirable_service_flags)
{
    FakeNodeClock clock{};
    std::unique_ptr<PeerManager> peerman = PeerManager::make(*m_node.connman, *m_node.addrman, nullptr, *m_node.chainman, *m_node.mempool, *m_node.warnings, {});
    auto consensus = m_node.chainman->GetParams().GetConsensus();

    // Check we start connecting to full nodes
    ServiceFlags peer_flags{NODE_WITNESS | NODE_NETWORK_LIMITED};
    BOOST_CHECK(peerman->GetDesirableServiceFlags(peer_flags) == ServiceFlags(NODE_NETWORK | NODE_WITNESS));

    // Make peerman aware of the initial best block and verify we accept limited peers when we start close to the tip time.
    auto tip = WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip());
    uint64_t tip_block_time = tip->GetBlockTime();
    int tip_block_height = tip->nHeight;
    peerman->SetBestBlock(tip_block_height, std::chrono::seconds{tip_block_time});

    clock.set(std::chrono::seconds{tip_block_time + 1}); // Set node time to tip time
    BOOST_CHECK(peerman->GetDesirableServiceFlags(peer_flags) == ServiceFlags(NODE_NETWORK_LIMITED | NODE_WITNESS));

    // Check we don't disallow limited peers connections when we are behind but still recoverable (below the connection safety window)
    clock += std::chrono::seconds{consensus.nPowTargetSpacing * (NODE_NETWORK_LIMITED_ALLOW_CONN_BLOCKS - 1)};
    BOOST_CHECK(peerman->GetDesirableServiceFlags(peer_flags) == ServiceFlags(NODE_NETWORK_LIMITED | NODE_WITNESS));

    // Check we disallow limited peers connections when we are further than the limited peers safety window
    clock += std::chrono::seconds{consensus.nPowTargetSpacing * 2};
    BOOST_CHECK(peerman->GetDesirableServiceFlags(peer_flags) == ServiceFlags(NODE_NETWORK | NODE_WITNESS));

    // By now, we tested that the connections desirable services flags change based on the node's time proximity to the tip.
    // Now, perform the same tests for when the node receives a block.
    m_node.validation_signals->RegisterValidationInterface(peerman.get());

    // First, verify a block in the past doesn't enable limited peers connections
    // At this point, our time is (NODE_NETWORK_LIMITED_ALLOW_CONN_BLOCKS + 1) * 10 minutes ahead the tip's time.
    mineBlock(m_node, clock, /*block_time=*/std::chrono::seconds{tip_block_time + 1});
    BOOST_CHECK(peerman->GetDesirableServiceFlags(peer_flags) == ServiceFlags(NODE_NETWORK | NODE_WITNESS));

    // Verify a block close to the tip enables limited peers connections
    mineBlock(m_node, clock, /*block_time=*/GetTime<std::chrono::seconds>());
    BOOST_CHECK(peerman->GetDesirableServiceFlags(peer_flags) == ServiceFlags(NODE_NETWORK_LIMITED | NODE_WITNESS));

    // Lastly, verify the stale tip checks can disallow limited peers connections after not receiving blocks for a prolonged period.
    clock += std::chrono::seconds{consensus.nPowTargetSpacing * NODE_NETWORK_LIMITED_ALLOW_CONN_BLOCKS + 1};
    BOOST_CHECK(peerman->GetDesirableServiceFlags(peer_flags) == ServiceFlags(NODE_NETWORK | NODE_WITNESS));
}

namespace {
struct HistoricalFetchTestHarness {
    node::NodeContext& m_node;
    FakeNodeClock m_clock;
    ConnmanTestMsg m_connman;
    std::unique_ptr<PeerManager> m_peerman;
    NodeId m_next_id{1};

    HistoricalFetchTestHarness(node::NodeContext& node, PeerManager::Options opts = {})
        : m_node{node},
          m_clock{Now<NodeSeconds>()},
          m_connman{0x1337, 0x1337, *node.addrman, *node.netgroupman, Params()}
    {
        m_peerman = PeerManager::make(m_connman, *node.addrman, nullptr, *node.chainman, *node.mempool, *node.warnings, opts);
        CConnman::Options conn_opts;
        conn_opts.m_msgproc = m_peerman.get();
        m_connman.Init(conn_opts);
    }

    ~HistoricalFetchTestHarness()
    {
        for (CNode* node : m_connman.TestNodes()) {
            m_peerman->FinalizeNode(*node);
        }
        m_peerman.reset();
        m_connman.ClearTestNodes();
    }

    CNode* AddPeer(ServiceFlags services)
    {
        CAddress addr{};
        auto* node = new CNode{m_next_id++, nullptr, addr, 0, 0, addr, "", ConnectionType::OUTBOUND_FULL_RELAY, false, 0};
        m_connman.AddTestNode(*node);
        WITH_LOCK(NetEventsInterface::g_msgproc_mutex,
                  m_connman.Handshake(*node, /*successfully_connected=*/true,
                                      services, ServiceFlags(NODE_WITNESS), PROTOCOL_VERSION, /*relay_txs=*/true));
        m_connman.FlushSendBuffer(*node);
        return node;
    }

    CBlock MineAndStoreBlock()
    {
        auto& block_template_manager{*Assert(m_node.block_template_manager)};
        auto block_template{block_template_manager.CreateNewTemplate({})};
        BOOST_REQUIRE(block_template);
        CBlock block{block_template->block};
        block.hashMerkleRoot = BlockMerkleRoot(block);
        while (!CheckProofOfWork(block.GetHash(), block.nBits, m_node.chainman->GetConsensus())) ++block.nNonce;
        Assert(m_node.chainman->ProcessNewBlock(std::make_shared<const CBlock>(block), /*force_processing=*/true, /*min_pow_checked=*/true, nullptr));
        m_node.validation_signals->SyncWithValidationInterfaceQueue();
        return block;
    }

    void DeliverBlock(CNode& peer, const CBlock& block)
    {
        m_connman.FlushSendBuffer(peer);
        peer.fPauseSend = false;
        BOOST_REQUIRE(m_connman.ReceiveMsgFrom(peer, NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(block))));
        peer.fPauseSend = false;
        WITH_LOCK(NetEventsInterface::g_msgproc_mutex, while (m_connman.ProcessMessagesOnce(peer)) {});
    }

    bool PeerHasPendingSend(CNode& peer) const
    {
        LOCK(peer.cs_vSend);
        if (!peer.vSendMsg.empty()) return true;
        const auto& [to_send, _more, _msg_type] = peer.m_transport->GetBytesToSend(false);
        return !to_send.empty();
    }

    void PruneBlock(const uint256& hash)
    {
        int file_num{-1};
        {
            LOCK(::cs_main);
            const CBlockIndex* pindex{m_node.chainman->m_blockman.LookupBlockIndex(hash)};
            BOOST_REQUIRE(pindex != nullptr);
            file_num = pindex->GetBlockPos().nFile;
            m_node.chainman->m_blockman.PruneOneBlockFile(file_num);
            m_node.chainman->m_blockman.m_have_pruned = true;
        }
        m_node.chainman->m_blockman.UnlinkPrunedFiles({file_num});
    }

    bool BlockHasDataOnDisk(const uint256& hash) const
    {
        LOCK(::cs_main);
        const CBlockIndex* pindex{m_node.chainman->m_blockman.LookupBlockIndex(hash)};
        return pindex != nullptr && (pindex->nStatus & BLOCK_HAVE_DATA) != 0;
    }
};
} // namespace

BOOST_AUTO_TEST_CASE(historical_fetch_ephemeral_non_persistence_and_mutated_block)
{
    HistoricalFetchTestHarness harness{m_node};
    // Mine block 1, force a new block file, then mine block 2 so block 1 can be pruned cleanly.
    const CBlock block1{harness.MineAndStoreBlock()};
    {
        LOCK(::cs_main);
        const CBlockIndex* p1{m_node.chainman->m_blockman.LookupBlockIndex(block1.GetHash())};
        BOOST_REQUIRE(p1 != nullptr);
        m_node.chainman->m_blockman.GetBlockFileInfo(p1->GetBlockPos().nFile)->nSize = node::MAX_BLOCKFILE_SIZE;
    }
    harness.MineAndStoreBlock();
    harness.PruneBlock(block1.GetHash());
    BOOST_REQUIRE(!harness.BlockHasDataOnDisk(block1.GetHash()));

    CNode* peer0{harness.AddPeer(ServiceFlags(NODE_NETWORK | NODE_WITNESS))};
    CNode* peer1{harness.AddPeer(ServiceFlags(NODE_NETWORK | NODE_WITNESS))};

    std::optional<util::Expected<std::shared_ptr<const CBlock>, PeerManager::HistoricalBlockFetchError>> result;
    int callback_count{0};
    const uint64_t req_id{harness.m_peerman->FetchHistoricalBlock(
        block1.GetHash(),
        [&](auto res) {
            ++callback_count;
            result = std::move(res);
        })};
    BOOST_REQUIRE_NE(req_id, 0U);
    BOOST_CHECK_EQUAL(harness.m_peerman->GetHistoricalFetchStats().active_requests, 1U);

    // Identify which peer received the GETDATA and feed it a mutated block (duplicate coinbase tx).
    CNode* first_peer{harness.PeerHasPendingSend(*peer0) ? peer0 : peer1};
    CNode* second_peer{first_peer == peer0 ? peer1 : peer0};
    BOOST_REQUIRE(harness.PeerHasPendingSend(*first_peer));
    harness.m_connman.FlushSendBuffer(*first_peer);

    CBlock mutated{block1};
    mutated.vtx.push_back(mutated.vtx.front());
    harness.DeliverBlock(*first_peer, mutated);

    // Mutated block must NOT satisfy the request or persist to disk; fetch rotates to second_peer.
    BOOST_CHECK_EQUAL(callback_count, 0);
    BOOST_CHECK(!harness.BlockHasDataOnDisk(block1.GetHash()));
    BOOST_CHECK(harness.PeerHasPendingSend(*second_peer));
    harness.m_connman.FlushSendBuffer(*second_peer);

    // Deliver the valid block from second_peer.
    harness.DeliverBlock(*second_peer, block1);
    BOOST_REQUIRE_EQUAL(callback_count, 1);
    BOOST_REQUIRE(result.has_value());
    BOOST_REQUIRE(result->has_value());
    BOOST_CHECK_EQUAL((**result)->GetHash(), block1.GetHash());

    // Ephemeral non-persistence invariant: BLOCK_HAVE_DATA remains false on disk!
    BOOST_CHECK(!harness.BlockHasDataOnDisk(block1.GetHash()));
    const auto stats{harness.m_peerman->GetHistoricalFetchStats()};
    BOOST_CHECK_EQUAL(stats.pending_requests, 0U);
    BOOST_CHECK_EQUAL(stats.active_requests, 0U);
    BOOST_CHECK_EQUAL(stats.reserved_bytes, 0U);
}

BOOST_AUTO_TEST_CASE(historical_fetch_timeout_rotation_late_reply_and_duplicate_drop)
{
    PeerManager::Options opts;
    opts.historical_fetch_timeout = std::chrono::seconds{15};
    HistoricalFetchTestHarness harness{m_node, opts};

    const CBlock block1{harness.MineAndStoreBlock()};
    {
        LOCK(::cs_main);
        const CBlockIndex* p1{m_node.chainman->m_blockman.LookupBlockIndex(block1.GetHash())};
        BOOST_REQUIRE(p1 != nullptr);
        m_node.chainman->m_blockman.GetBlockFileInfo(p1->GetBlockPos().nFile)->nSize = node::MAX_BLOCKFILE_SIZE;
    }
    harness.MineAndStoreBlock();
    harness.PruneBlock(block1.GetHash());
    BOOST_REQUIRE(!harness.BlockHasDataOnDisk(block1.GetHash()));

    CNode* peer0{harness.AddPeer(ServiceFlags(NODE_NETWORK | NODE_WITNESS))};
    CNode* peer1{harness.AddPeer(ServiceFlags(NODE_NETWORK | NODE_WITNESS))};

    std::optional<util::Expected<std::shared_ptr<const CBlock>, PeerManager::HistoricalBlockFetchError>> result;
    int callback_count{0};
    const uint64_t req_id{harness.m_peerman->FetchHistoricalBlock(
        block1.GetHash(),
        [&](auto res) {
            ++callback_count;
            result = std::move(res);
        })};
    BOOST_REQUIRE_NE(req_id, 0U);

    CNode* first_peer{harness.PeerHasPendingSend(*peer0) ? peer0 : peer1};
    CNode* second_peer{first_peer == peer0 ? peer1 : peer0};
    BOOST_REQUIRE(harness.PeerHasPendingSend(*first_peer));
    harness.m_connman.FlushSendBuffer(*first_peer);

    // Advance mock clock past per-peer timeout and pump -> rotate without disconnecting first_peer.
    harness.m_clock += std::chrono::seconds{16};
    harness.m_peerman->PumpHistoricalBlockFetches();
    BOOST_CHECK(!first_peer->fDisconnect);
    BOOST_CHECK_EQUAL(callback_count, 0);
    BOOST_REQUIRE(harness.PeerHasPendingSend(*second_peer));
    harness.m_connman.FlushSendBuffer(*second_peer);

    // Late reply from first_peer is accepted once!
    harness.DeliverBlock(*first_peer, block1);
    BOOST_REQUIRE_EQUAL(callback_count, 1);
    BOOST_REQUIRE(result && *result);
    BOOST_CHECK_EQUAL((**result)->GetHash(), block1.GetHash());
    BOOST_CHECK(!harness.BlockHasDataOnDisk(block1.GetHash()));

    // Duplicate reply from second_peer is silently dropped without disconnecting or writing to blk*.dat.
    harness.DeliverBlock(*second_peer, block1);
    BOOST_CHECK_EQUAL(callback_count, 1);
    BOOST_CHECK(!second_peer->fDisconnect);
    BOOST_CHECK(!harness.BlockHasDataOnDisk(block1.GetHash()));
}

BOOST_AUTO_TEST_CASE(historical_fetch_per_peer_cap_byte_budget_and_pause_during_sync)
{
    PeerManager::Options opts;
    opts.historical_fetch_max_bytes = 16 * 1024 * 1024; // 2 slots of 8 MiB
    HistoricalFetchTestHarness harness{m_node, opts};

    const CBlock b1{harness.MineAndStoreBlock()};
    const CBlock b2{harness.MineAndStoreBlock()};
    const CBlock b3{harness.MineAndStoreBlock()};
    const CBlock b4{harness.MineAndStoreBlock()};

    CNode* peer0{harness.AddPeer(ServiceFlags(NODE_NETWORK | NODE_WITNESS))};
    CNode* peer1{harness.AddPeer(ServiceFlags(NODE_NETWORK | NODE_WITNESS))};
    CNode* peer2{harness.AddPeer(ServiceFlags(NODE_NETWORK | NODE_WITNESS))};

    // Put a normal consensus block request in flight to verify historical fetches pause during tip sync.
    {
        const CBlockIndex* tip{WITH_LOCK(::cs_main, return m_node.chainman->ActiveTip())};
        BOOST_REQUIRE(tip != nullptr);
        BOOST_REQUIRE(harness.m_peerman->FetchBlock(peer0->GetId(), *tip));
        harness.m_connman.FlushSendBuffer(*peer0);
    }

    int cb1{0}, cb2{0}, cb3{0}, cb4{0};
    const uint64_t r1{harness.m_peerman->FetchHistoricalBlock(b1.GetHash(), [&](auto) { ++cb1; })};
    BOOST_REQUIRE_NE(r1, 0U);
    {
        const auto stats{harness.m_peerman->GetHistoricalFetchStats()};
        BOOST_CHECK_EQUAL(stats.pending_requests, 1U);
        BOOST_CHECK_EQUAL(stats.active_requests, 0U);
        BOOST_CHECK_EQUAL(stats.reserved_bytes, 0U);
    }
    BOOST_CHECK(!harness.PeerHasPendingSend(*peer0));
    BOOST_CHECK(!harness.PeerHasPendingSend(*peer1));
    BOOST_CHECK(!harness.PeerHasPendingSend(*peer2));

    // Complete normal in-flight block so mapBlocksInFlight empties, then pump.
    harness.DeliverBlock(*peer0, b4);
    harness.m_peerman->PumpHistoricalBlockFetches();
    BOOST_CHECK_EQUAL(harness.m_peerman->GetHistoricalFetchStats().active_requests, 1U);

    // Queue 3 more blocks: decoded byte budget (16 MiB) must cap active_requests at 2 despite 3 archival peers.
    BOOST_REQUIRE_NE(harness.m_peerman->FetchHistoricalBlock(b2.GetHash(), [&](auto) { ++cb2; }), 0U);
    BOOST_REQUIRE_NE(harness.m_peerman->FetchHistoricalBlock(b3.GetHash(), [&](auto) { ++cb3; }), 0U);
    BOOST_REQUIRE_NE(harness.m_peerman->FetchHistoricalBlock(b4.GetHash(), [&](auto) { ++cb4; }), 0U);

    {
        const auto stats{harness.m_peerman->GetHistoricalFetchStats()};
        BOOST_CHECK_EQUAL(stats.pending_requests, 4U);
        BOOST_CHECK_EQUAL(stats.active_requests, 2U);
        BOOST_CHECK_EQUAL(stats.reserved_bytes, 16U * 1024U * 1024U);
    }

    // Deliver b1 from whichever peer owns it -> b3 should immediately promote to active.
    for (CNode* peer : {peer0, peer1, peer2}) {
        harness.DeliverBlock(*peer, b1);
    }
    BOOST_CHECK_EQUAL(cb1, 1);
    {
        const auto stats{harness.m_peerman->GetHistoricalFetchStats()};
        BOOST_CHECK_EQUAL(stats.pending_requests, 3U);
        BOOST_CHECK_EQUAL(stats.active_requests, 2U);
        BOOST_CHECK_EQUAL(stats.reserved_bytes, 16U * 1024U * 1024U);
    }

    // Deliver remaining blocks.
    for (const CBlock& b : {b2, b3, b4}) {
        for (CNode* peer : {peer0, peer1, peer2}) {
            harness.DeliverBlock(*peer, b);
        }
    }
    BOOST_CHECK_EQUAL(cb2, 1);
    BOOST_CHECK_EQUAL(cb3, 1);
    BOOST_CHECK_EQUAL(cb4, 1);
    BOOST_CHECK_EQUAL(harness.m_peerman->GetHistoricalFetchStats().pending_requests, 0U);
}

BOOST_AUTO_TEST_CASE(historical_fetch_reorg_discard_cancel_and_shutdown)
{
    HistoricalFetchTestHarness harness{m_node};
    const CBlock block1{harness.MineAndStoreBlock()};
    {
        LOCK(::cs_main);
        const CBlockIndex* p1{m_node.chainman->m_blockman.LookupBlockIndex(block1.GetHash())};
        BOOST_REQUIRE(p1 != nullptr);
        m_node.chainman->m_blockman.GetBlockFileInfo(p1->GetBlockPos().nFile)->nSize = node::MAX_BLOCKFILE_SIZE;
    }
    const CBlock block2{harness.MineAndStoreBlock()};
    harness.PruneBlock(block1.GetHash());
    BOOST_REQUIRE(!harness.BlockHasDataOnDisk(block1.GetHash()));

    CNode* peer0{harness.AddPeer(ServiceFlags(NODE_NETWORK | NODE_WITNESS))};

    // 1) Explicit cancellation immediately delivers Cancelled and drops any late reply without disk writes.
    std::optional<PeerManager::HistoricalBlockFetchError> cancel_err;
    const uint64_t cancel_id{harness.m_peerman->FetchHistoricalBlock(
        block1.GetHash(),
        [&](auto res) {
            if (!res) cancel_err = res.error();
        })};
    BOOST_REQUIRE_NE(cancel_id, 0U);
    harness.m_peerman->CancelHistoricalBlockFetch(cancel_id);
    BOOST_REQUIRE(cancel_err.has_value());
    BOOST_CHECK(*cancel_err == PeerManager::HistoricalBlockFetchError::Cancelled);
    BOOST_CHECK_EQUAL(harness.m_peerman->GetHistoricalFetchStats().reserved_bytes, 0U);

    harness.DeliverBlock(*peer0, block1);
    BOOST_CHECK(!harness.BlockHasDataOnDisk(block1.GetHash()));

    // 2) Mid-fetch reorg invalidating block2 must discard the fetch with NotFoundOnActiveChain.
    std::optional<PeerManager::HistoricalBlockFetchError> reorg_err;
    const uint64_t reorg_id{harness.m_peerman->FetchHistoricalBlock(
        block2.GetHash(),
        [&](auto res) {
            if (!res) reorg_err = res.error();
        })};
    BOOST_REQUIRE_NE(reorg_id, 0U);

    {
        BlockValidationState state;
        CBlockIndex* p2{WITH_LOCK(::cs_main, return m_node.chainman->m_blockman.LookupBlockIndex(block2.GetHash()))};
        BOOST_REQUIRE(p2 != nullptr);
        BOOST_REQUIRE(m_node.chainman->ActiveChainstate().InvalidateBlock(state, p2));
        BOOST_REQUIRE(m_node.chainman->ActiveChainstate().ActivateBestChain(state));
    }
    harness.m_peerman->PumpHistoricalBlockFetches();
    BOOST_REQUIRE(reorg_err.has_value());
    BOOST_CHECK(*reorg_err == PeerManager::HistoricalBlockFetchError::NotFoundOnActiveChain);

    // 3) PeerManager destruction cancels all still-in-flight requests cleanly.
    std::optional<PeerManager::HistoricalBlockFetchError> shutdown_err;
    const uint64_t shutdown_id{harness.m_peerman->FetchHistoricalBlock(
        block1.GetHash(),
        [&](auto res) {
            if (!res) shutdown_err = res.error();
        })};
    BOOST_REQUIRE_NE(shutdown_id, 0U);
    harness.m_peerman->FinalizeNode(*peer0);
    // Re-add an archival peer to verify destructor teardown specifically.
    CNode* peer1{harness.AddPeer(ServiceFlags(NODE_NETWORK | NODE_WITNESS))};
    (void)peer1;
    shutdown_err.reset();
    const uint64_t shutdown_id2{harness.m_peerman->FetchHistoricalBlock(
        block1.GetHash(),
        [&](auto res) {
            if (!res) shutdown_err = res.error();
        })};
    BOOST_REQUIRE_NE(shutdown_id2, 0U);
    for (CNode* node : harness.m_connman.TestNodes()) {
        // Destroy PeerManager directly with an active request in flight!
        (void)node;
    }
    harness.m_peerman.reset();
    BOOST_REQUIRE(shutdown_err.has_value());
    BOOST_CHECK(*shutdown_err == PeerManager::HistoricalBlockFetchError::Cancelled);
    // Recreate empty peerman so harness destructor's FinalizeNode loop is safe.
    harness.m_peerman = PeerManager::make(harness.m_connman, *m_node.addrman, nullptr, *m_node.chainman, *m_node.mempool, *m_node.warnings, {});
    for (CNode* node : harness.m_connman.TestNodes()) {
        harness.m_peerman->InitializeNode(*node, ServiceFlags(NODE_WITNESS));
    }
}

BOOST_AUTO_TEST_SUITE_END()
