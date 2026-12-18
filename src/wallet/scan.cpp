// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <core_memusage.h>
#include <crypto/sha256.h>
#include <interfaces/chain.h>
#include <logging.h>
#include <primitives/block.h>
#include <script/script.h>
#include <sync.h>
#include <util/check.h>
#include <util/strencodings.h>
#include <wallet/scan.h>
#include <wallet/scriptpubkeyman.h>
#include <wallet/wallet.h>
#include <wallet/walletdb.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <condition_variable>
#include <map>
#include <stdexcept>
#include <utility>
#include <vector>

using interfaces::BlockFetchError;
using interfaces::BlockRef;
using interfaces::FoundBlock;
using interfaces::HistoryRecoveryOutcome;
using interfaces::HistoryRecoveryPhase;
using interfaces::HistoryRecoveryProgress;
using interfaces::HistoryRecoveryProgressFn;
using interfaces::HistoryRecoveryResult;

namespace wallet {

int64_t ChainScanner::ScanFromTime(int64_t startTime, const WalletRescanReserver& reserver)
{
    // Find starting block. May be null if nCreateTime is greater than the
    // highest blockchain timestamp, in which case there is nothing that needs
    // to be scanned.
    int start_height = 0;
    uint256 start_block;
    bool start = m_wallet.chain().findFirstBlockWithTimeAndHeight(startTime - TIMESTAMP_WINDOW, 0, FoundBlock().hash(start_block).height(start_height));
    m_wallet.WalletLogPrintf("%s: Rescanning last %i blocks", __func__, start ? WITH_LOCK(m_wallet.cs_wallet, return m_wallet.GetLastBlockHeight()) - start_height + 1 : 0);

    if (start) {
        // TODO: this should take into account failure by ScanResult::USER_ABORT
        ScanResult result = Scan(start_block, start_height, /*max_height=*/{}, reserver, /*save_progress=*/false);
        if (result.status == ScanResult::FAILURE) {
            int64_t time_max;
            CHECK_NONFATAL(m_wallet.chain().findBlock(result.last_failed_block, FoundBlock().maxTime(time_max)));
            return time_max + TIMESTAMP_WINDOW + 1;
        }
    }
    return startTime;
}

bool WalletRescanReserver::reserve(bool with_passphrase) {
    assert(!m_could_reserve);
    if (!m_wallet.Scanner().TryReserve(with_passphrase)) {
        return false;
    }
    m_could_reserve = true;
    return true;
}

bool WalletRescanReserver::isReserved() const {
    return (m_could_reserve && m_wallet.Scanner().IsScanning());
}

WalletRescanReserver::~WalletRescanReserver() {
    if (m_could_reserve) {
        m_wallet.Scanner().Release();
    }
}

bool ChainScanner::TryReserve(bool with_passphrase) {
    if (m_scanning.exchange(true)) return false;
    // Discard any abort request left over from previous reservation, so
    // that an abort requested while the reservation is held always applies
    // to abort this rescan, even if it arrives before the scan loop starts.
    m_abort = false;
    m_scanning_with_passphrase = with_passphrase;
    m_scanning_start = SteadyClock::now();
    m_scanning_progress = 0;
    return true;
}

void ChainScanner::Release() {
    m_scanning = false;
    m_scanning_with_passphrase = false;
}

void ChainScanner::SetAbortWakeup(std::function<void()> wakeup)
{
    LOCK(m_abort_mutex);
    m_abort_wakeup = std::move(wakeup);
}

void ChainScanner::Abort()
{
    std::function<void()> wakeup;
    {
        LOCK(m_abort_mutex);
        m_abort = true;
        wakeup = m_abort_wakeup;
    }
    if (wakeup) wakeup();
}

namespace {
class FastWalletRescanFilter
{
public:
    FastWalletRescanFilter(const CWallet& wallet) : m_wallet(wallet)
    {
        // create initial filter with scripts from all ScriptPubKeyMans
        for (auto spkm : m_wallet.GetAllScriptPubKeyMans()) {
            auto desc_spkm{dynamic_cast<DescriptorScriptPubKeyMan*>(spkm)};
            assert(desc_spkm != nullptr);
            AddScriptPubKeys(desc_spkm);
            // save each range descriptor's end for possible future filter updates
            if (desc_spkm->IsHDEnabled()) {
                m_last_range_ends.emplace(desc_spkm->GetID(), desc_spkm->GetEndRange());
            }
        }
    }

    void UpdateIfNeeded()
    {
        // repopulate filter with new scripts if top-up has happened since last iteration
        for (const auto& [desc_spkm_id, last_range_end] : m_last_range_ends) {
            auto desc_spkm{dynamic_cast<DescriptorScriptPubKeyMan*>(m_wallet.GetScriptPubKeyMan(desc_spkm_id))};
            assert(desc_spkm != nullptr);
            int32_t current_range_end{desc_spkm->GetEndRange()};
            if (current_range_end > last_range_end) {
                AddScriptPubKeys(desc_spkm, last_range_end);
                m_last_range_ends.at(desc_spkm->GetID()) = current_range_end;
            }
        }
    }

    std::optional<bool> MatchesBlock(const uint256& block_hash) const
    {
        return m_wallet.chain().blockFilterMatchesAny(BlockFilterType::BASIC, block_hash, m_filter_set);
    }

private:
    const CWallet& m_wallet;
    /** Map for keeping track of each range descriptor's last seen end range.
      * This information is used to detect whether new addresses were derived
      * (that is, if the current end range is larger than the saved end range)
      * after processing a block and hence a filter set update is needed to
      * take possible keypool top-ups into account.
      */
    std::map<uint256, int32_t> m_last_range_ends;
    GCSFilter::ElementSet m_filter_set;

    void AddScriptPubKeys(const DescriptorScriptPubKeyMan* desc_spkm, int32_t last_range_end = 0)
    {
        for (const auto& script_pub_key : desc_spkm->GetScriptPubKeys(last_range_end)) {
            m_filter_set.emplace(script_pub_key.begin(), script_pub_key.end());
        }
    }
};

static bool ShouldFetchBlock(const FastWalletRescanFilter& filter, const uint256& block_hash, int block_height) {
    auto matches_block{filter.MatchesBlock(block_hash)};
    if (matches_block.has_value()) {
        if (*matches_block) {
            LogDebug(BCLog::SCAN, "Fast rescan: inspect block %d [%s] (filter matched)\n", block_height, block_hash.ToString());
            return true;
        } else {
            return false;
        }
    } else {
        LogDebug(BCLog::SCAN, "Fast rescan: inspect block %d [%s] (WARNING: block filter not found!)\n", block_height, block_hash.ToString());
        return true;
    }
}
} // namespace

bool ChainScanner::QueueNextBlock(const uint256& block_hash, int block_height, std::optional<std::pair<uint256, int>>& next_block, std::optional<int> max_height) {
    bool block_still_active = false;
    bool has_next_block = false;
    uint256 next_block_hash;
    m_wallet.chain().findBlock(block_hash, FoundBlock().inActiveChain(block_still_active).nextBlock(FoundBlock().inActiveChain(has_next_block).hash(next_block_hash)));

    // Queue the next block if it exists and is within range. Whether the scan
    // has caught up with the wallet's tip is checked after the current block
    // is processed, so blocks connected while it was being processed are not
    // missed.
    if (has_next_block && (!max_height || block_height < *max_height)) {
        next_block = {{next_block_hash, block_height + 1}};
    }

    return block_still_active;
}

void ChainScanner::UpdateProgress(const LoopState& state, double progress_current, int block_height) {
    m_scanning_progress = 0;
    double progress_diff = state.progress_end - state.progress_begin;

    // avoid divide-by-zero for single block scan range (i.e. start and stop hashes are equal)
    if (progress_diff <= 0.0) return;
    m_scanning_progress = (progress_current - state.progress_begin) / progress_diff;

    if (block_height % 100 == 0) {
        m_wallet.ShowProgress(strprintf("[%s] %s", m_wallet.DisplayName(), _("Rescanning…")),
                              std::max(1, std::min(99, (int)(m_scanning_progress.load() * 100))));
    }
}

void ChainScanner::UpdateTipIfChanged(LoopState& state) {
    const uint256 new_tip = WITH_LOCK(m_wallet.cs_wallet, return m_wallet.GetLastBlockHash());
    if (new_tip != state.tip_hash) {
        state.tip_hash = new_tip;
        state.progress_end = m_wallet.chain().guessVerificationProgress(state.tip_hash);
    }
}

bool ChainScanner::ScanBlockData(const CBlock& block, const uint256& block_hash, int block_height,
                                 bool save_progress, const CBlockLocator* locator)
{
    if (block.IsNull()) return false;

    {
        // cs_wallet is a RecursiveMutex; ScanBlockData may be called
        // with cs_wallet already held as in AttachChain or without it.
        LOCK(m_wallet.cs_wallet);
        for (size_t posInBlock = 0; posInBlock < block.vtx.size(); ++posInBlock) {
            m_wallet.SyncTransaction(
                block.vtx[posInBlock], TxStateConfirmed{block_hash, block_height,
                static_cast<int>(posInBlock)},
                /*rescanning_old_block=*/true);
        }

        if (save_progress && locator && !locator->IsNull()) {
            m_wallet.WalletLogPrintf("Saving scan progress %d.", block_height);
            WalletBatch batch(m_wallet.GetDatabase());
            batch.WriteBestBlock(*locator);
        }
    }
    return true;
}

bool ChainScanner::ScanBlock(const uint256& block_hash, int block_height, bool save_progress) {
    // Read block data and locator if needed (the locator is usually null unless we need to save progress)
    CBlock block;
    CBlockLocator loc;
    // Find block
    FoundBlock found_block{FoundBlock().data(block)};
    if (save_progress) found_block.locator(loc);
    m_wallet.chain().findBlock(block_hash, found_block);

    if (block.IsNull()) return false;
    return ScanBlockData(block, block_hash, block_height, save_progress, save_progress ? &loc : nullptr);
}

ScanResult ChainScanner::Scan(const uint256& start_block, int start_height, std::optional<int> max_height,
                              const WalletRescanReserver& reserver, bool save_progress) {
    constexpr auto INTERVAL_TIME{60s};
    auto current_time{reserver.now()};
    auto start_time{reserver.now()};

    assert(reserver.isReserved());
    auto& chain = m_wallet.chain();

    std::unique_ptr<FastWalletRescanFilter> fast_rescan_filter;
    if (chain.hasBlockFilterIndex(BlockFilterType::BASIC)) fast_rescan_filter = std::make_unique<FastWalletRescanFilter>(m_wallet);

    m_wallet.WalletLogPrintf("Rescan started from block %s... (%s)", start_block.ToString(),
                fast_rescan_filter ? "fast variant using block filters" : "slow variant inspecting all blocks");

    // show rescan progress in GUI as dialog or on splashscreen, if rescan required on startup (e.g. due to corruption)
    m_wallet.ShowProgress(strprintf("[%s] %s", m_wallet.DisplayName(), _("Rescanning…")), 0);

    ScanResult result;
    LoopState state;
    state.tip_hash = WITH_LOCK(m_wallet.cs_wallet, return m_wallet.GetLastBlockHash());
    uint256 end_hash = state.tip_hash;
    if (max_height) chain.findAncestorByHeight(state.tip_hash, *max_height, FoundBlock().hash(end_hash));
    state.progress_begin = chain.guessVerificationProgress(start_block);
    state.progress_end = chain.guessVerificationProgress(end_hash);
    double progress_current = state.progress_begin;
    std::optional<std::pair<uint256, int>> next_block = {{start_block, start_height}};
    int block_height = start_height;
    while (!m_abort && !chain.shutdownRequested()) {
        if (!next_block) break;

        const uint256 block_hash = next_block->first;
        block_height = next_block->second;
        next_block.reset();
        // Look up the current block's position separately from reading its
        // data below, because reading is slow and there might be a reorg
        // while it is read.
        const bool block_still_active = QueueNextBlock(block_hash, block_height, next_block, max_height);

        progress_current = chain.guessVerificationProgress(block_hash);
        UpdateProgress(state, progress_current, block_height);

        bool next_interval = reserver.now() >= current_time + INTERVAL_TIME;
        if (next_interval) {
            current_time = reserver.now();
            m_wallet.WalletLogPrintf("Still rescanning. At block %d. Progress=%f", block_height, progress_current);
        }

        bool fetch_block{true};
        if (fast_rescan_filter) {
            fast_rescan_filter->UpdateIfNeeded();
            fetch_block = ShouldFetchBlock(*fast_rescan_filter, block_hash, block_height);
        }

        if (fetch_block && !block_still_active) {
            // Abort scan if a block that needs to be inspected is no longer
            // active, to prevent marking transactions as coming from the
            // wrong block. A block skipped by the filter can stay skipped:
            // it has no successor in the active chain, so the scan ends
            // successfully at the reorg point and the replacement blocks are
            // handled by blockConnected notifications.
            result.last_failed_block = block_hash;
            result.status = ScanResult::FAILURE;
            break;
        }
        if (!fetch_block || ScanBlock(block_hash, block_height, save_progress && next_interval)) {
            // scanned the block, or skipped it via the filter: record it as
            // the most recent successfully scanned block
            result.last_scanned_block = block_hash;
            result.last_scanned_height = block_height;
        } else {
            // could not scan block, keep scanning but record this block as the most recent failure
            result.last_failed_block = block_hash;
            result.status = ScanResult::FAILURE;
        }

        // Stop scanning once the wallet's tip is reached, re-reading the height
        // after the block was processed so a tip extension that happened
        // meanwhile is picked up. If scanning with cs_wallet locked (AttachChain),
        // blocks connected during rescan are handled after scanning is complete
        // via blockConnected notifications. Without the lock, newly added blocks
        // are re-processed here if the notifications were handled and the last
        // block height was updated.
        if (block_height >= WITH_LOCK(m_wallet.cs_wallet, return m_wallet.GetLastBlockHeight())) {
            break;
        }

        if (!max_height) UpdateTipIfChanged(state);
    }
    if (!max_height) {
        m_wallet.WalletLogPrintf("Scanning current mempool transactions.");
        WITH_LOCK(m_wallet.cs_wallet, chain.requestMempoolTransactions(m_wallet));
    }
    m_wallet.ShowProgress(strprintf("[%s] %s", m_wallet.DisplayName(), _("Rescanning…")), 100); // hide progress dialog in GUI
    if (m_abort) {
        m_wallet.WalletLogPrintf("Rescan aborted at block %d. Progress=%f", block_height, progress_current);
        result.status = ScanResult::USER_ABORT;
    } else if (chain.shutdownRequested()) {
        m_wallet.WalletLogPrintf("Rescan interrupted by shutdown request at block %d. Progress=%f", block_height, progress_current);
        result.status = ScanResult::USER_ABORT;
    } else {
        m_wallet.WalletLogPrintf("Rescan completed in %15dms", Ticks<std::chrono::milliseconds>(reserver.now() - start_time));
    }
    return result;
}

namespace {
constexpr int PRUNED_FILTER_BATCH_SIZE{1024};
constexpr int PRUNED_MAX_SCRIPT_PASSES{8};
constexpr size_t PRUNED_MAX_PREFETCH_SLOTS{8};
constexpr size_t PRUNED_ESTIMATED_INFLIGHT_BLOCK_BYTES{8 * 1024 * 1024};
constexpr size_t PRUNED_MAX_BUFFERED_DECODED_BYTES{32 * 1024 * 1024};
constexpr auto PRUNED_WAIT_POLL_INTERVAL{std::chrono::milliseconds{50}};
constexpr auto PRUNED_FILTER_SYNC_TIMEOUT{std::chrono::seconds{30}};

struct PrunedScanRange {
    int start_height{0};
    int end_height{0};
    GCSFilter::ElementSet scripts;
};

struct WalletScriptSnapshot {
    GCSFilter::ElementSet all_scripts;
    GCSFilter::ElementSet delta_scripts;
    std::vector<ManagerCheckpoint> checkpoints;
};

std::string ComputeScriptSetHash(const std::unordered_set<CScript, SaltedSipHasher>& scripts)
{
    std::vector<std::vector<unsigned char>> sorted;
    sorted.reserve(scripts.size());
    for (const CScript& script : scripts) {
        sorted.emplace_back(script.begin(), script.end());
    }
    std::sort(sorted.begin(), sorted.end());

    CSHA256 hasher;
    for (const auto& script : sorted) {
        const uint64_t size{static_cast<uint64_t>(script.size())};
        std::array<unsigned char, 8> length_bytes{};
        for (size_t i{0}; i < length_bytes.size(); ++i) {
            length_bytes[i] = static_cast<unsigned char>((size >> (i * 8)) & 0xFF);
        }
        hasher.Write(length_bytes.data(), length_bytes.size());
        if (!script.empty()) {
            hasher.Write(script.data(), script.size());
        }
    }
    std::array<unsigned char, CSHA256::OUTPUT_SIZE> digest{};
    hasher.Finalize(digest.data());
    return HexStr(digest);
}

WalletScriptSnapshot SnapshotWalletScripts(const CWallet& wallet, const std::vector<ManagerCheckpoint>* prev_checkpoints)
{
    std::map<uint256, ManagerCheckpoint> prev_by_id;
    if (prev_checkpoints) {
        for (const auto& cp : *prev_checkpoints) {
            prev_by_id.emplace(cp.spkm_id, cp);
        }
    }

    WalletScriptSnapshot snapshot;
    LOCK(wallet.cs_wallet);
    for (ScriptPubKeyMan* spkm : wallet.GetAllScriptPubKeyMans()) {
        if (!spkm) continue;
        const auto* desc_spkm{dynamic_cast<const DescriptorScriptPubKeyMan*>(spkm)};
        const uint256 id{spkm->GetID()};
        const auto scripts{spkm->GetScriptPubKeys()};
        for (const CScript& script : scripts) {
            if (script.empty() || script.front() == OP_RETURN) {
                throw std::runtime_error{"Compact block filters do not cover an unspendable wallet descriptor."};
            }
            snapshot.all_scripts.emplace(script.begin(), script.end());
        }

        if (desc_spkm && desc_spkm->IsHDEnabled()) {
            const int32_t range_end{desc_spkm->GetEndRange()};
            snapshot.checkpoints.push_back(ManagerCheckpoint{
                .spkm_id = id,
                .range_end = range_end,
                .script_set_hash = {},
            });
            if (prev_checkpoints) {
                const auto prev_it{prev_by_id.find(id)};
                if (prev_it == prev_by_id.end() || prev_it->second.range_end < 0 || range_end < prev_it->second.range_end) {
                    for (const CScript& script : scripts) {
                        snapshot.delta_scripts.emplace(script.begin(), script.end());
                    }
                } else if (range_end > prev_it->second.range_end) {
                    for (const CScript& script : desc_spkm->GetScriptPubKeys(prev_it->second.range_end)) {
                        if (script.empty() || script.front() == OP_RETURN) {
                            throw std::runtime_error{"Compact block filters do not cover an unspendable wallet descriptor."};
                        }
                        snapshot.delta_scripts.emplace(script.begin(), script.end());
                    }
                }
            }
        } else {
            const std::string hash{ComputeScriptSetHash(scripts)};
            snapshot.checkpoints.push_back(ManagerCheckpoint{
                .spkm_id = id,
                .range_end = -1,
                .script_set_hash = hash,
            });
            if (prev_checkpoints) {
                const auto prev_it{prev_by_id.find(id)};
                if (prev_it == prev_by_id.end() || prev_it->second.range_end != -1 || prev_it->second.script_set_hash != hash) {
                    for (const CScript& script : scripts) {
                        snapshot.delta_scripts.emplace(script.begin(), script.end());
                    }
                }
            }
        }
    }

    std::sort(snapshot.checkpoints.begin(), snapshot.checkpoints.end(), [](const ManagerCheckpoint& a, const ManagerCheckpoint& b) {
        return a.spkm_id < b.spkm_id;
    });
    return snapshot;
}

std::optional<uint256> GetActiveBlockHash(interfaces::Chain& chain, int height)
{
    const auto tip_height{chain.getHeight()};
    if (!tip_height || height < 0 || height > *tip_height) return std::nullopt;
    const uint256 tip_hash{chain.getBlockHash(*tip_height)};
    bool in_active{false};
    if (height == *tip_height) {
        if (chain.findBlock(tip_hash, FoundBlock().inActiveChain(in_active)) && in_active) {
            return tip_hash;
        }
        return std::nullopt;
    }
    uint256 hash;
    if (chain.findAncestorByHeight(tip_hash, height, FoundBlock().hash(hash).inActiveChain(in_active)) && in_active) {
        return hash;
    }
    return std::nullopt;
}

struct PrefetchState {
    struct Slot {
        bool ready{false};
        bool from_network{false};
        util::Expected<std::shared_ptr<const CBlock>, BlockFetchError> result{
            util::Unexpected{BlockFetchError::Cancelled}};
        size_t reserved_bytes{0};
        std::unique_ptr<interfaces::BlockFetchHandle> handle;
    };

    Mutex mutex;
    std::condition_variable cv;
    bool aborted GUARDED_BY(mutex){false};
    std::map<size_t, Slot> slots GUARDED_BY(mutex);
    size_t total_reserved_bytes GUARDED_BY(mutex){0};

    void NotifyAbort() EXCLUSIVE_LOCKS_REQUIRED(!mutex)
    {
        {
            LOCK(mutex);
            aborted = true;
        }
        cv.notify_all();
    }

    void CancelAll() EXCLUSIVE_LOCKS_REQUIRED(!mutex)
    {
        std::vector<std::unique_ptr<interfaces::BlockFetchHandle>> handles;
        {
            LOCK(mutex);
            handles.reserve(slots.size());
            for (auto& [_, slot] : slots) {
                if (slot.handle) handles.push_back(std::move(slot.handle));
            }
            slots.clear();
            total_reserved_bytes = 0;
        }
        for (auto& handle : handles) {
            if (handle) handle->cancel();
        }
    }
};

std::string FetchErrorMessage(BlockFetchError error)
{
    switch (error) {
    case BlockFetchError::NotFoundOnActiveChain:
        return "The blockchain changed during recovery. Retry wallet history recovery.";
    case BlockFetchError::NoArchivalPeers:
        return "No connected peer can supply historical blocks. Connect to the network and retry wallet history recovery.";
    case BlockFetchError::TimedOut:
        return "Historical block download did not complete. Check the connection and retry wallet history recovery.";
    case BlockFetchError::Cancelled:
        return {};
    case BlockFetchError::PausedForSync:
        return "Waiting for the node to finish synchronizing.";
    case BlockFetchError::Failed:
        return "Historical block download failed. Retry wallet history recovery.";
    }
    return "Historical block download failed. Retry wallet history recovery.";
}
} // namespace

HistoryRecoveryResult ChainScanner::RecoverPrunedHistory(
    HistoryRecoveryProgressFn on_progress,
    std::optional<int> start_height_override)
{
    auto& chain{m_wallet.chain()};
    HistoryRecoveryProgress progress;
    auto emit = [&] {
        if (on_progress) on_progress(progress);
    };
    auto finish = [&](HistoryRecoveryOutcome outcome, HistoryRecoveryPhase phase, std::string detail = {}, bool needs_unlock = false) -> HistoryRecoveryResult {
        progress.phase = phase;
        progress.detail = detail;
        progress.needs_unlock = needs_unlock;
        if (phase == HistoryRecoveryPhase::Complete) {
            progress.current = 1;
            progress.total = 1;
            m_scanning_progress = 1.0;
        }
        emit();
        return HistoryRecoveryResult{.outcome = outcome, .error = std::move(detail)};
    };

    auto is_cancelled = [&]() {
        return m_abort.load() || chain.shutdownRequested();
    };

    try {
        progress.phase = HistoryRecoveryPhase::Checking;
        emit();
        if (chain.shutdownRequested()) return finish(HistoryRecoveryOutcome::Cancelled, HistoryRecoveryPhase::Cancelled);

        if (!chain.isPruneMode() || !chain.hasBlockFilterIndex(BlockFilterType::BASIC)) {
            return finish(HistoryRecoveryOutcome::Disabled, HistoryRecoveryPhase::Disabled);
        }
        if (!WITH_LOCK(m_wallet.cs_wallet, return m_wallet.IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS))) {
            return finish(HistoryRecoveryOutcome::Disabled, HistoryRecoveryPhase::Disabled);
        }
        if (chain.isInitialBlockDownload()) {
            return finish(HistoryRecoveryOutcome::Retry, HistoryRecoveryPhase::WaitingForNode, "Waiting for the node to finish synchronizing.");
        }
        if (!chain.isActiveChainValidated()) {
            return finish(HistoryRecoveryOutcome::Retry, HistoryRecoveryPhase::WaitingForNode, "Waiting for background blockchain validation.");
        }

        const auto tip_height_opt{chain.getHeight()};
        if (!tip_height_opt) {
            return finish(HistoryRecoveryOutcome::Retry, HistoryRecoveryPhase::WaitingForNode, "Waiting for the node to finish synchronizing.");
        }
        int end_height{*tip_height_opt};

        const auto filter_synced_height{chain.getBlockFilterIndexSyncedHeight(BlockFilterType::BASIC)};
        if (!filter_synced_height || *filter_synced_height < end_height) {
            progress.current = filter_synced_height.value_or(0);
            progress.total = end_height;
            return finish(HistoryRecoveryOutcome::Retry, HistoryRecoveryPhase::WaitingForFilters, "Waiting for compact block filters.");
        }

        if (WITH_LOCK(m_wallet.cs_wallet, return m_wallet.IsLocked())) {
            return finish(HistoryRecoveryOutcome::Retry, HistoryRecoveryPhase::WaitingForWallet, "Unlock the wallet to recover its history.", /*needs_unlock=*/true);
        }

        // Check for blank wallets before reserving a rescan so concurrent
        // importdescriptors calls are never blocked while waiting for descriptors.
        if (WITH_LOCK(m_wallet.cs_wallet, return m_wallet.GetAllScriptPubKeyMans().empty())) {
            return finish(HistoryRecoveryOutcome::Retry, HistoryRecoveryPhase::WaitingForWallet, "Waiting for wallet descriptors.");
        }

        WalletRescanReserver reserver(m_wallet);
        if (!reserver.reserve()) {
            return finish(HistoryRecoveryOutcome::Retry, HistoryRecoveryPhase::WaitingForWallet, "Waiting for the current wallet scan.");
        }

        auto prefetch_state{std::make_shared<PrefetchState>()};
        struct WakeupGuard {
            ChainScanner& scanner;
            std::shared_ptr<PrefetchState> state;
            ~WakeupGuard()
            {
                scanner.SetAbortWakeup({});
                if (state) state->CancelAll();
            }
        } wakeup_guard{*this, prefetch_state};
        SetAbortWakeup([prefetch_state] { prefetch_state->NotifyAbort(); });
        if (is_cancelled()) {
            return finish(HistoryRecoveryOutcome::Cancelled, HistoryRecoveryPhase::Cancelled);
        }

        const auto anchor_opt{GetActiveBlockHash(chain, end_height)};
        if (!anchor_opt) {
            return finish(HistoryRecoveryOutcome::Failed, HistoryRecoveryPhase::Failed,
                          "The blockchain changed during recovery. Retry wallet history recovery.");
        }
        uint256 anchor{*anchor_opt};

        const int base_start{start_height_override ? std::clamp(*start_height_override, 0, end_height) : 0};

        // Read and validate any persisted per-descriptor checkpoint when scanning
        // without an explicit start_height override.
        std::optional<HistoryRecoveryCheckpoint> valid_checkpoint;
        if (!start_height_override) {
            HistoryRecoveryCheckpoint stored;
            bool has_stored{false};
            {
                LOCK(m_wallet.cs_wallet);
                WalletBatch batch(m_wallet.GetDatabase());
                has_stored = batch.ReadHistoryRecoveryCheckpoint(stored);
            }
            if (has_stored &&
                stored.version == HistoryRecoveryCheckpoint::CURRENT_VERSION &&
                stored.height >= 0 &&
                stored.height <= end_height) {
                if (const auto cp_hash{GetActiveBlockHash(chain, stored.height)}; cp_hash && *cp_hash == stored.block_hash) {
                    valid_checkpoint = std::move(stored);
                }
            }
        }

        WalletScriptSnapshot current_snapshot{SnapshotWalletScripts(
            m_wallet, valid_checkpoint ? &valid_checkpoint->managers : nullptr)};
        if (current_snapshot.all_scripts.empty()) {
            return finish(HistoryRecoveryOutcome::Retry, HistoryRecoveryPhase::WaitingForWallet, "Waiting for wallet descriptors.");
        }

        std::vector<PrunedScanRange> scan_ranges;
        if (valid_checkpoint) {
            if (!current_snapshot.delta_scripts.empty()) {
                scan_ranges.push_back(PrunedScanRange{
                    .start_height = 0,
                    .end_height = valid_checkpoint->height,
                    .scripts = std::move(current_snapshot.delta_scripts),
                });
            }
            if (valid_checkpoint->height < end_height) {
                scan_ranges.push_back(PrunedScanRange{
                    .start_height = valid_checkpoint->height + 1,
                    .end_height = end_height,
                    .scripts = current_snapshot.all_scripts,
                });
            }
        } else {
            scan_ranges.push_back(PrunedScanRange{
                .start_height = base_start,
                .end_height = end_height,
                .scripts = current_snapshot.all_scripts,
            });
        }

        auto verify_anchor = [&](int height, const uint256& expected_hash) -> bool {
            const auto actual{GetActiveBlockHash(chain, height)};
            return actual && *actual == expected_hash;
        };

        int script_passes{1};
        while (true) {
            if (is_cancelled()) {
                return finish(HistoryRecoveryOutcome::Cancelled, HistoryRecoveryPhase::Cancelled);
            }

            int blocks_to_scan{0};
            for (const auto& range : scan_ranges) {
                if (range.start_height <= range.end_height) {
                    blocks_to_scan += range.end_height - range.start_height + 1;
                }
            }

            std::vector<BlockRef> candidates;
            if (blocks_to_scan > 0) {
                int scanned_in_pass{0};
                progress.phase = HistoryRecoveryPhase::Scanning;
                progress.current = 0;
                progress.total = blocks_to_scan;
                progress.total_blocks += blocks_to_scan;
                progress.detail.clear();
                emit();

                for (const auto& range : scan_ranges) {
                    if (range.start_height > range.end_height || range.scripts.empty()) continue;
                    auto matcher{chain.createBlockFilterMatcher(BlockFilterType::BASIC, range.scripts)};
                    if (!matcher) {
                        return finish(HistoryRecoveryOutcome::Failed, HistoryRecoveryPhase::Failed,
                                      "The compact block filter index is no longer available. Wallet history recovery is incomplete.");
                    }

                    for (int start{range.start_height}; start <= range.end_height;) {
                        if (is_cancelled()) {
                            return finish(HistoryRecoveryOutcome::Cancelled, HistoryRecoveryPhase::Cancelled);
                        }
                        if (!verify_anchor(end_height, anchor)) {
                            return finish(HistoryRecoveryOutcome::Failed, HistoryRecoveryPhase::Failed,
                                          "The blockchain changed during recovery. Retry wallet history recovery.");
                        }

                        const int remaining{range.end_height - start + 1};
                        const int chunk{std::min(remaining, PRUNED_FILTER_BATCH_SIZE)};
                        auto batch{matcher->matchRange(start, anchor, chunk)};
                        if (!batch) {
                            return finish(HistoryRecoveryOutcome::Failed, HistoryRecoveryPhase::Failed, batch.error());
                        }
                        if (batch->last_height < start) {
                            return finish(HistoryRecoveryOutcome::Failed, HistoryRecoveryPhase::Failed,
                                          "Compact block filters could not be read. Wallet history recovery is incomplete.");
                        }

                        for (const BlockRef& match : batch->matches) {
                            candidates.push_back(match);
                        }

                        const int batch_count{batch->last_height - start + 1};
                        scanned_in_pass += batch_count;
                        progress.scanned_blocks += batch_count;
                        progress.phase = HistoryRecoveryPhase::Scanning;
                        progress.current = scanned_in_pass;
                        progress.total = blocks_to_scan;
                        m_scanning_progress = 0.5 * (static_cast<double>(scanned_in_pass) / std::max(1, blocks_to_scan));
                        emit();

                        if (batch->last_height >= range.end_height) break;
                        start = batch->last_height + 1;
                    }
                }
            }

            std::sort(candidates.begin(), candidates.end(), [](const BlockRef& a, const BlockRef& b) {
                return a.height < b.height;
            });
            candidates.erase(std::unique(candidates.begin(), candidates.end(), [](const BlockRef& a, const BlockRef& b) {
                return a.height == b.height && a.hash == b.hash;
            }), candidates.end());

            if (!candidates.empty()) {
                const int total_candidates{static_cast<int>(candidates.size())};
                progress.matched_blocks += total_candidates;

                size_t next_to_fetch{0};
                auto top_up_prefetch = [&](size_t head_pos) {
                    while (next_to_fetch < candidates.size()) {
                        if (is_cancelled()) return;
                        {
                            LOCK(prefetch_state->mutex);
                            if (next_to_fetch > head_pos) {
                                if (prefetch_state->slots.size() >= PRUNED_MAX_PREFETCH_SLOTS) break;
                                if (prefetch_state->total_reserved_bytes + PRUNED_ESTIMATED_INFLIGHT_BLOCK_BYTES > PRUNED_MAX_BUFFERED_DECODED_BYTES) {
                                    break;
                                }
                            }
                        }

                        const size_t idx{next_to_fetch++};
                        const BlockRef& cand{candidates[idx]};
                        const bool from_network{!chain.haveBlockOnDisk(cand.height)};
                        {
                            LOCK(prefetch_state->mutex);
                            auto& slot{prefetch_state->slots[idx]};
                            slot.from_network = from_network;
                            slot.reserved_bytes = PRUNED_ESTIMATED_INFLIGHT_BLOCK_BYTES;
                            prefetch_state->total_reserved_bytes += PRUNED_ESTIMATED_INFLIGHT_BLOCK_BYTES;
                        }

                        auto handle{chain.fetchHistoricalBlock(
                            cand.hash,
                            [prefetch_state, idx](util::Expected<std::shared_ptr<const CBlock>, BlockFetchError> fetch_res) {
                                {
                                    LOCK(prefetch_state->mutex);
                                    auto it{prefetch_state->slots.find(idx)};
                                    if (it != prefetch_state->slots.end() && !it->second.ready) {
                                        it->second.ready = true;
                                        it->second.result = std::move(fetch_res);
                                        size_t actual_bytes{0};
                                        if (it->second.result && *it->second.result) {
                                            actual_bytes = std::max<size_t>(1, RecursiveDynamicUsage(**it->second.result));
                                        }
                                        Assume(prefetch_state->total_reserved_bytes >= it->second.reserved_bytes);
                                        prefetch_state->total_reserved_bytes -= it->second.reserved_bytes;
                                        it->second.reserved_bytes = actual_bytes;
                                        prefetch_state->total_reserved_bytes += actual_bytes;
                                    }
                                }
                                prefetch_state->cv.notify_all();
                            })};

                        std::unique_ptr<interfaces::BlockFetchHandle> discard_handle;
                        {
                            LOCK(prefetch_state->mutex);
                            auto it{prefetch_state->slots.find(idx)};
                            if (it != prefetch_state->slots.end() && !it->second.ready) {
                                it->second.handle = std::move(handle);
                            } else {
                                discard_handle = std::move(handle);
                            }
                        }
                    }
                };

                int completed{0};
                for (size_t pos{0}; pos < candidates.size(); ++pos) {
                    if (is_cancelled()) {
                        prefetch_state->CancelAll();
                        return finish(HistoryRecoveryOutcome::Cancelled, HistoryRecoveryPhase::Cancelled);
                    }
                    if (!verify_anchor(end_height, anchor) || !verify_anchor(candidates[pos].height, candidates[pos].hash)) {
                        prefetch_state->CancelAll();
                        return finish(HistoryRecoveryOutcome::Failed, HistoryRecoveryPhase::Failed,
                                      "The blockchain changed during recovery. Retry wallet history recovery.");
                    }

                    top_up_prefetch(pos);

                    bool ready_now{false};
                    {
                        LOCK(prefetch_state->mutex);
                        auto it{prefetch_state->slots.find(pos)};
                        ready_now = (it != prefetch_state->slots.end() && it->second.ready);
                    }
                    if (!ready_now) {
                        progress.phase = HistoryRecoveryPhase::Downloading;
                        progress.current = completed;
                        progress.total = total_candidates;
                        progress.detail.clear();
                        emit();
                    }

                    util::Expected<std::shared_ptr<const CBlock>, BlockFetchError> fetch_res{
                        util::Unexpected{BlockFetchError::Cancelled}};
                    bool from_network{false};
                    std::unique_ptr<interfaces::BlockFetchHandle> finished_handle;
                    {
                        WAIT_LOCK(prefetch_state->mutex, lock);
                        while (true) {
                            if (prefetch_state->aborted || is_cancelled()) {
                                break;
                            }
                            auto it{prefetch_state->slots.find(pos)};
                            if (it != prefetch_state->slots.end() && it->second.ready) {
                                fetch_res = std::move(it->second.result);
                                from_network = it->second.from_network;
                                finished_handle = std::move(it->second.handle);
                                Assume(prefetch_state->total_reserved_bytes >= it->second.reserved_bytes);
                                prefetch_state->total_reserved_bytes -= it->second.reserved_bytes;
                                prefetch_state->slots.erase(it);
                                break;
                            }
                            prefetch_state->cv.wait_for(lock, PRUNED_WAIT_POLL_INTERVAL);
                        }
                    }
                    finished_handle.reset();

                    if (is_cancelled()) {
                        prefetch_state->CancelAll();
                        return finish(HistoryRecoveryOutcome::Cancelled, HistoryRecoveryPhase::Cancelled);
                    }

                    if (!fetch_res) {
                        prefetch_state->CancelAll();
                        const BlockFetchError err{fetch_res.error()};
                        if (err == BlockFetchError::Cancelled) {
                            return finish(HistoryRecoveryOutcome::Cancelled, HistoryRecoveryPhase::Cancelled);
                        }
                        if (err == BlockFetchError::PausedForSync) {
                            return finish(HistoryRecoveryOutcome::Retry, HistoryRecoveryPhase::WaitingForNode, FetchErrorMessage(err));
                        }
                        return finish(HistoryRecoveryOutcome::Failed, HistoryRecoveryPhase::Failed, FetchErrorMessage(err));
                    }

                    if (from_network) {
                        ++progress.downloaded_blocks;
                    }

                    if (!verify_anchor(end_height, anchor) || !verify_anchor(candidates[pos].height, candidates[pos].hash)) {
                        prefetch_state->CancelAll();
                        return finish(HistoryRecoveryOutcome::Failed, HistoryRecoveryPhase::Failed,
                                      "The blockchain changed during recovery. Retry wallet history recovery.");
                    }

                    progress.phase = HistoryRecoveryPhase::Rescanning;
                    progress.current = completed;
                    progress.total = total_candidates;
                    progress.detail.clear();
                    emit();

                    const std::shared_ptr<const CBlock>& block{*fetch_res};
                    if (!block || !ScanBlockData(*block, candidates[pos].hash, candidates[pos].height, /*save_progress=*/false)) {
                        prefetch_state->CancelAll();
                        return finish(HistoryRecoveryOutcome::Failed, HistoryRecoveryPhase::Failed,
                                      "The wallet did not finish scanning a historical block. Retry wallet history recovery.");
                    }

                    ++completed;
                    ++progress.rescanned_blocks;
                    progress.phase = HistoryRecoveryPhase::Rescanning;
                    progress.current = completed;
                    progress.total = total_candidates;
                    m_scanning_progress = 0.5 + 0.49 * (static_cast<double>(completed) / std::max(1, total_candidates));
                    emit();

                    top_up_prefetch(pos + 1);
                }
                prefetch_state->CancelAll();
            }

            if (!verify_anchor(end_height, anchor)) {
                return finish(HistoryRecoveryOutcome::Failed, HistoryRecoveryPhase::Failed,
                              "The blockchain changed during recovery. Retry wallet history recovery.");
            }

            WalletScriptSnapshot updated_snapshot{SnapshotWalletScripts(m_wallet, &current_snapshot.checkpoints)};
            auto current_height_opt{chain.getHeight()};
            if (!current_height_opt || !verify_anchor(end_height, anchor)) {
                return finish(HistoryRecoveryOutcome::Failed, HistoryRecoveryPhase::Failed,
                              "The blockchain changed during recovery. Retry wallet history recovery.");
            }

            if (updated_snapshot.delta_scripts.empty() && *current_height_opt == end_height) {
                progress.phase = HistoryRecoveryPhase::Rescanning;
                progress.current = 0;
                progress.total = 1;
                progress.detail = "Checking current wallet activity.";
                emit();

                WITH_LOCK(m_wallet.cs_wallet, chain.requestMempoolTransactions(m_wallet));

                updated_snapshot = SnapshotWalletScripts(m_wallet, &current_snapshot.checkpoints);
                current_height_opt = chain.getHeight();
                if (!current_height_opt || !verify_anchor(end_height, anchor)) {
                    return finish(HistoryRecoveryOutcome::Failed, HistoryRecoveryPhase::Failed,
                                  "The blockchain changed during recovery. Retry wallet history recovery.");
                }
            }

            if (updated_snapshot.all_scripts.empty()) {
                return finish(HistoryRecoveryOutcome::Failed, HistoryRecoveryPhase::Failed,
                              "Wallet descriptors disappeared during recovery. Retry wallet history recovery.");
            }

            const int current_height{*current_height_opt};
            if (current_height < end_height) {
                return finish(HistoryRecoveryOutcome::Failed, HistoryRecoveryPhase::Failed,
                              "The blockchain changed during recovery. Retry wallet history recovery.");
            }

            if (updated_snapshot.delta_scripts.empty() && current_height == end_height) {
                if (!start_height_override || *start_height_override == 0) {
                    LOCK(m_wallet.cs_wallet);
                    WalletBatch batch(m_wallet.GetDatabase());
                    batch.WriteHistoryRecoveryCheckpoint(HistoryRecoveryCheckpoint{
                        .version = HistoryRecoveryCheckpoint::CURRENT_VERSION,
                        .height = end_height,
                        .block_hash = anchor,
                        .managers = updated_snapshot.checkpoints,
                    });
                }
                return finish(HistoryRecoveryOutcome::Complete, HistoryRecoveryPhase::Complete);
            }

            if (script_passes >= PRUNED_MAX_SCRIPT_PASSES) {
                return finish(HistoryRecoveryOutcome::Failed, HistoryRecoveryPhase::Failed,
                              "Wallet history recovery exceeded the maximum number of script passes.");
            }

            const int prev_end_height{end_height};
            if (current_height > end_height) {
                const auto new_anchor_opt{GetActiveBlockHash(chain, current_height)};
                if (!new_anchor_opt || !verify_anchor(end_height, anchor)) {
                    return finish(HistoryRecoveryOutcome::Failed, HistoryRecoveryPhase::Failed,
                                  "The blockchain changed during recovery. Retry wallet history recovery.");
                }
                const auto deadline{SteadyClock::now() + PRUNED_FILTER_SYNC_TIMEOUT};
                while (true) {
                    if (is_cancelled()) {
                        return finish(HistoryRecoveryOutcome::Cancelled, HistoryRecoveryPhase::Cancelled);
                    }
                    if (!verify_anchor(current_height, *new_anchor_opt)) {
                        return finish(HistoryRecoveryOutcome::Failed, HistoryRecoveryPhase::Failed,
                                      "The blockchain changed during recovery. Retry wallet history recovery.");
                    }
                    const auto synced_now{chain.getBlockFilterIndexSyncedHeight(BlockFilterType::BASIC)};
                    if (synced_now && *synced_now >= current_height) {
                        break;
                    }
                    progress.phase = HistoryRecoveryPhase::WaitingForFilters;
                    progress.current = synced_now.value_or(0);
                    progress.total = current_height;
                    progress.detail = "Waiting for compact filters for new blocks.";
                    emit();
                    if (SteadyClock::now() >= deadline) {
                        return finish(HistoryRecoveryOutcome::Failed, HistoryRecoveryPhase::Failed,
                                      "Compact block filters did not catch up with new blocks. Retry wallet history recovery.");
                    }
                    WAIT_LOCK(prefetch_state->mutex, lock);
                    if (!prefetch_state->aborted && !is_cancelled()) {
                        prefetch_state->cv.wait_for(lock, PRUNED_WAIT_POLL_INTERVAL);
                    }
                }
                end_height = current_height;
                anchor = *new_anchor_opt;
            }

            scan_ranges.clear();
            if (!updated_snapshot.delta_scripts.empty()) {
                scan_ranges.push_back(PrunedScanRange{
                    .start_height = base_start,
                    .end_height = prev_end_height,
                    .scripts = std::move(updated_snapshot.delta_scripts),
                });
            }
            if (end_height > prev_end_height) {
                scan_ranges.push_back(PrunedScanRange{
                    .start_height = prev_end_height + 1,
                    .end_height = end_height,
                    .scripts = updated_snapshot.all_scripts,
                });
            }

            current_snapshot = std::move(updated_snapshot);
            ++script_passes;
        }
    } catch (const std::exception& e) {
        return finish(HistoryRecoveryOutcome::Failed, HistoryRecoveryPhase::Failed, e.what());
    }
}
}
