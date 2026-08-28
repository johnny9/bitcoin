# Utreexo compatibility profile

This document pins the compatibility rules used by the experimental Utreexo
implementation. Utreexo support does not alter Bitcoin consensus and must not advertise
stable P2P capabilities while the referenced BIPs remain drafts.

The initial implementation is based on:

- Utreexo BIPs 181, 182, and 183 at `utreexo/biptreexo` commit
  `917bdf3d344e69bfe387af5c0d761c93a91bbd95`.
- Utreexod at commit `079df652d5af63fb7831fa6a0376d252a0f084a4`.
- Floresta at commit `4056f7ec9d1f3788be26c46996155ec2101e7774`.
- The Go accumulator library at commit
  `9869ffeefc970ab0aa46a7408589112a8970ddea`.

Any incompatible change in those drafts requires an explicit profile change and new
cross-implementation vectors.

Mainnet performance observations, optimization sequencing, and the remaining Floresta
AssumeUtreexo import workflow are tracked in [Utreexo future work](utreexo-future-work.md).

The safety checkpoints in this profile are copied from the pinned Floresta revision, not
silently updated to a newer release. Mainnet is pinned at height 939,969 and default signet at
height 296,870. The block hash, `NumLeaves`, and ordered roots are independently represented in
`utreexo_checkpoints.json` and checked by both Core and Floresta tests.

## Leaf commitment

`LeafData` is the full committed preimage. `CompactLeafData` will be a distinct wire
type and must be reconstructed into `LeafData` before hashing.

The serialized leaf preimage is:

| Field | Encoding |
| --- | --- |
| Creating block hash | 32 bytes, Bitcoin internal/serialized byte order |
| Creating transaction ID | 32 bytes, Bitcoin internal/serialized byte order |
| Output index | unsigned 32-bit little endian |
| Header code | unsigned 32-bit little endian |
| Amount | unsigned 64-bit little endian, satoshis |
| Script length | Bitcoin CompactSize |
| Script pubkey | exact script bytes |

The header code is `(height << 1) | is_coinbase`. Heights must fit in 31 bits.

The leaf hash is
`SHA-512/256(SHA-512("UtreexoV1") || SHA-512("UtreexoV1") || leaf_preimage)`.
SHA-512/256 uses its standardized initialization vectors; it is not truncated SHA-512.
Accumulator parent nodes are untagged `SHA-512/256(left || right)` hashes.

Hash byte strings and accumulator hashes in fixtures are displayed in serialization order.
Block hashes and transaction IDs supplied as user-facing hex are displayed in Bitcoin's
customary reversed order and are reversed by their normal Core parsers before serialization.

## Exclusions and ordering

The following outputs are excluded:

- scripts beginning with `OP_RETURN`;
- scripts longer than 10,000 bytes;
- outputs created and spent in the same block.

Same-block spends are omitted from both additions and deletion proofs. Remaining deletions
are applied as one batch before additions. Additions retain block transaction order and output
order. The coinbase outputs created at mainnet heights 91,722 and 91,812 are added to the
accumulator even though their transaction IDs were later duplicated. Their creating block hash
makes the Utreexo leaves distinct from the replacement outputs. The original leaves remain
unspendable, matching Floresta and utreexod's historical BIP30 handling.

## Interoperability fixtures

Shared leaf fixtures live in `src/test/data/utreexo_leaf.json`. They contain the committed
fields, exact serialized bytes or a size/digest commitment, and final tagged hash so Go, Rust,
and C++ implementations can test the same preimages without relying on one another's serializer.

The fixture set covers real mainnet and testnet outputs, zero and maximum fields, standard
and arbitrary scripts, CompactSize boundaries, `OP_RETURN`, and scripts of exactly 10,000
and 10,001 bytes. `test/utreexo/floresta_compat.py` runs these fixtures through the pinned
Floresta `LeafData` and consensus script-exclusion implementations. See
`test/utreexo/README.md` for the reproducible cross-client workflow.

## Stump state and internal encoding

An empty `UtreexoStump` is initialized with `num_leaves = 0` and no roots. Updates
authenticate and clear all deletions first, then append additions in caller order. The leaf
count is the number of leaves ever appended and therefore does not decrease when a leaf is
deleted. Roots are stored from the highest populated row to the lowest populated row, matching
rustreexo and the Go accumulator. An all-zero hash is the Core representation of an empty
branch and is rejected as a real leaf hash.

Proof verification accepts the canonical fixed 63-row positions produced by Floresta's
`MemForest`, while retaining support for dynamic positions used by older published test vectors.
Targets may arrive in input order rather than numeric order; verification pairs each target with
its deletion hash before sorting internally and rejects duplicates after position normalization.

The current Core-internal Stump encoding is:

| Field | Encoding |
| --- | --- |
| Number of leaves | unsigned 64-bit little endian |
| Number of roots | unsigned 64-bit little endian |
| Roots | root count times 32 raw bytes |

The proof encoding similarly uses an unsigned 64-bit target count, fixed-width targets, an
unsigned 64-bit proof-hash count, and raw 32-byte hashes. Decoders enforce count bounds,
preflight the remaining input before allocating, and reject trailing data. These are internal
formats, not assigned P2P encodings.

Floresta's pinned rustreexo 0.6.0 disk serializer prefixes each root with an enum tag, so its
serialized Stump is deliberately not byte-compatible with Core's raw-root format or the pinned
Go serializer. `utreexo_stump.json` records both encodings for the same state. Interoperability
tests compare accumulator semantics, proof positions, roots, and both explicitly named disk
encodings instead of treating one client's private storage bytes as a wire format.

## Index and Forest state

`-utreexo=roots` enables a `BaseIndex` that requests block undo data. For each validated block,
it reconstructs spent `LeafData` from the transaction outpoint and `CBlockUndo` coin, resolves
the creating block hash on that block's branch, applies the exclusions above, and updates an
internal Forest. The Forest retains the contracted tree topology used by rustreexo: when a leaf
is deleted, its sibling replaces the removed branch and may move above the bottom row. Internal
positions use the minimum row count for the current Forest, while proof targets are translated to
the canonical fixed 63-row wire space. It exposes no proof service yet; "root-only" describes the
index capability, not an ability to update from a Stump alone.

On first initialization the Forest is empty and subsequent blocks are processed sequentially.
Roots and archive modes store the resulting leaf count and roots at every height. A fresh bridge
on a network with a pinned checkpoint instead uses the record-mode bootstrap described below;
pre-checkpoint historical Stumps and proofs are deliberately unavailable in that case. Deletion
and addition hashes are separate recovery records and are retained only within the bounded
recovery window around the durable `BaseIndex` marker. These records use Core's internal database
serialization and are not a P2P or cross-client format.

The current Forest is persisted in a separate LevelDB. Every live node has a stable numeric ID and
a record containing its hash, parent, children, and leaf flag. A second keyspace maps each live
leaf hash to its node ID. Metadata records the Forest block hash, height, `NumLeaves`, live-leaf
and node counts, root node IDs, root hashes, and next node ID. Operations walk these ID-linked
records directly. Startup reads and validates only metadata, the Stump, and at most 64 root
records; it does not reconstruct the complete topology in memory.

`-utreexocache=<MiB>` is the total Utreexo index memory budget (512 MiB by default). Half is
assigned to the BaseIndex database. Of the Forest half, one half is assigned to LevelDB and the
other half is divided between clean node records and the two experimental caches below. Cache
eviction does not affect correctness or persistence; it trades additional random reads for lower
RAM use.

`-utreexowriteback=<MiB>` reserves part of that final quarter for a format-preserving dirty
write-back overlay. It coalesces node records, leaf mappings, tombstones, and per-block undo across
blocks. `-utreexoleafcache=<MiB>` reserves another part for positive and negative leaf-position
lookups. Both options are experimental, accepted in `bitcoin.conf`, and disabled by default. Their
sum may not exceed one quarter of `-utreexocache`. The overlay begins flushing at 75% of its
allocation so batch serialization has headroom; a single exceptionally large block can temporarily
exceed the soft threshold because one block and its undo are never split across atomic commits.
`getutreexoinfo` reports the allocation, current and peak overlay size, clean cache capacities,
per-tier hits and evictions, and each flush reason.

For a brand-new mainnet or default-signet bridge, the Forest automatically starts in record mode.
It applies the exact same leaf additions, deletions, topology contractions, leaf-position updates,
tip markers, and bounded undo as normal mode, but skips proof construction and most interior-hash
updates before the pinned checkpoint. This removes repeated ancestor rewrites during the largest
part of the bootstrap. `getutreexoinfo` reports `forest.recording=true`; the current `state`,
historical pre-checkpoint roots, and proof RPCs are unavailable while that flag is set.

After recording the checkpoint block, the Forest traverses each root in postorder and hashes every
live interior node after its children. Rewrites are committed in bounded batches, so this pass does
not materialize the Forest in RAM. A persistent recording marker remains set throughout the pass.
If interrupted, startup either rewinds an uncommitted checkpoint block or safely repeats the hash
pass; only a final synchronous batch publishes the checkpoint roots and switches the Forest to
normal proof-producing mode. Progress is logged every 30 seconds. The resulting `NumLeaves` and
ordered roots must exactly match the pinned checkpoint before indexing continues.

Record mode is only used by bridge mode. Archive mode must construct every historical proof and
therefore uses normal hashing from genesis. Roots mode likewise preserves every historical Stump.
When a bridge opens an existing fully hashed Forest below the checkpoint, it durably switches that
Forest into record mode without discarding its topology, leaf map, or completed block progress.
The last fully hashed Stump remains the crash-recovery boundary until the next `BaseIndex` commit;
subsequent intermediate Stumps and proofs are deliberately unavailable. A persisted record-mode
Forest must be resumed with `-utreexo=bridge` or explicitly rebuilt.

Each block update records the prior values of every changed node and leaf key. With write-back
disabled, the changed keys, per-block undo, and new Forest metadata are written in one LevelDB WAL
batch per block. With write-back enabled, those logical updates remain visible through the bounded
overlay and repeated changes are coalesced until memory pressure or a BaseIndex durability barrier
publishes one atomic Forest batch. Reorgs restore the exact prior records from either in-memory or
persisted undo instead of replaying from genesis. Undo and block-delta recovery data are limited to
576 blocks behind the durable marker. Every update newer than that marker is retained even when
this temporarily exceeds 576 records, because it may be needed after an unclean shutdown.

The Forest database and `BaseIndex` database intentionally use separate atomic batches. Their
block hashes form a shared commit identity. On normal startup they match and no replay is needed.
Before `BaseIndex` publishes a locator, the Forest synchronously rewrites its tip marker; this
flushes every preceding node, leaf, and undo update in the Forest WAL. Startup reconciliation is
also synchronously flushed before recovery records in the index database may be pruned.
If a crash leaves the Forest ahead of the committed `BaseIndex` locator, startup rewinds it with
Utreexo undo. If the Forest is behind, startup replays only missing immutable block records. A
format version and the committed `(block hash, Stump)` marker remain in the same batch as the
`BaseIndex` best-block locator, so reconciliation finishes by checking both stores describe the
same committed state. Recovery beyond the retained window fails closed and requires
`-reindex-utreexo`; proof serving never starts from a partially reconciled Forest.

## Mainnet test operation

A first mainnet build requires an unpruned block store with block undo data back to genesis. Start
the node with, for example:

```sh
bitcoind -utreexo=bridge -utreexocache=1024
```

After the unchanged baseline passes the mainnet confirmation gate, a candidate configuration for
the same 1024 MiB total budget is:

```sh
bitcoind -utreexo=bridge -utreexocache=1024 \
  -utreexowriteback=128 -utreexoleafcache=64
```

This leaves 64 MiB of the Forest's clean-cache quarter for nodes. It is a benchmark starting point,
not a universal recommendation; compare fixed replay ranges and proof latency before changing it.

The index follows the validated chainstate, including the background validated chain when an
AssumeUTXO snapshot is active. Existing Core block and undo files are read locally; Bitcoin blocks
are not downloaded a second time. Until the mainnet compatibility checkpoint is reached and its
block hash, `NumLeaves`, and ordered roots match, `serving` remains false. Monitor progress with
`getindexinfo` and detailed Forest status with `getutreexoinfo`.

While the index is catching up, `debug.log` emits a `Utreexo performance` line every 30 seconds
and once at the end of a multi-block catch-up. It includes the current and target heights,
progress, block/addition/deletion rates, ETA, complete-block and delta latency, Forest update and
database latency, proof p95 latency, LRU hit rate, logical node/leaf I/O, database size and growth,
LevelDB compaction time, durability barriers, and observed Forest write stalls. A write stall is an
atomic Forest batch that takes at least 100 milliseconds; it is an observation, not a LevelDB
stop-write counter.

`getutreexoinfo` exposes the same measurements in machine-readable form. Its `performance` object
contains per-process index throughput, ETA, and phase latency. The `forest.cache`, `forest.io`, and
`forest.latency_ms` objects contain cumulative counters since this Forest store was opened.
Record-mode block latency and the completed full-hash pass count, node count, and latency are
reported separately in `forest.latency_ms`.
`forest.overlay` separates the logical, LevelDB-flushed, and synchronous durable heights, records
the maximum logical/durable gap and budget, and counts memory-pressure, durability, and record-mode
flushes. `forest.io` separates logical write requests from physical database operations and reports
cross-block coalescing and outputs created and spent before their leaf mapping reached disk.
`forest.database` reports current disk and estimated LevelDB memory use plus cumulative compaction
statistics. `proof_service` reports block- and transaction-proof P2P request, response, byte,
rate-limit, and latency counters. Proof p50 and p95 values are bounded-histogram estimates;
LevelDB table and compaction byte counts inherit the precision of LevelDB's statistics property.
These diagnostics do not enable additional debug categories and are available in every enabled
mode.

### Long-term metrics recording

`contrib/utreexo/utreexo_metrics.py` records the machine-readable diagnostics as one durable JSON
object per line. Each sample contains the complete results of `getutreexoinfo`, `getindexinfo`,
`getblockchaininfo`, and `getnetworkinfo`; individual RPC latency and errors; bitcoind RSS, swap,
thread, CPU, syscall, and storage-I/O counters; bitcoind cgroup CPU, memory, swap, I/O, and memory
events; host memory, load, and datadir filesystem capacity; the deployed binary version and SHA256;
and derived checkpoint, tip, logical, and durable heights.
An RPC failure is recorded in the sample instead of creating a silent gap. The cookie is consumed
by `bitcoin-cli` and is never read or written to the metrics file.

For a single snapshot:

```sh
contrib/utreexo/utreexo_metrics.py \
  --bitcoin-cli=build-utreexo/bin/bitcoin-cli \
  --bitcoind=build-utreexo/bin/bitcoind \
  --datadir=/var/lib/bitcoind \
  --pid-file=/run/bitcoind/bitcoind.pid \
  --output=utreexo-metrics.jsonl --once
```

The default continuous interval is five minutes. Every line is flushed and `fsync`ed before the
next sample; use `--no-fsync` only when losing the final sample during a crash is acceptable. The
collector does not rotate or delete data. Configure `logrotate` according to the desired retention
period, and rotate with `copytruncate` because the collector opens the output only for each append.
The example `contrib/init/utreexo-metrics.service` runs it as the `bitcoin` user with idle I/O
priority. Adjust its installation paths before enabling it.

For example, inspect the recorded progress without transforming or discarding the source data:

```sh
jq -r '[.collected_at, .derived.forest_logical_height,
        .derived.blocks_to_checkpoint, .derived.blocks_to_tip,
        .rpc.getutreexoinfo.performance.blocks_per_second,
        .process.vm_rss_bytes] | @tsv' utreexo-metrics.jsonl
```

The on-disk format is experimental. After a format change or an unrecoverable marker mismatch,
restart once with `-reindex-utreexo` to wipe the Utreexo index, Forest, and any archive proof files,
then rebuild them from Core's retained blocks. Unrelated files in the proof directory are preserved.
Do not use that option when the required historical block or undo files have been pruned.

The corrected historical BIP30 leaf stream uses index format 3. An index created by an earlier
candidate is rejected at startup and must be rebuilt explicitly with `-reindex-utreexo`; it is
never silently reused or automatically wiped. A compatibility-checkpoint mismatch is durably
latched before the index stops. Subsequent service restarts fail immediately without repeating the
Forest scan or `HashAll`, and the log preserves the actual leaf count and every differing root.
Only an explicit Utreexo reindex clears that latch.

## Bridge, archive, and Floresta compatibility

`-utreexo=bridge` uses the same validated-chain index and durable Forest, and enables proof
serving only after the index has caught up to Core's validated active-chain tip. It does not
change Core's UTXO set, mempool validation, block validation, or mining behavior.

Every enabled mode appends `utreexo` to Core's BIP14 user-agent comments, for example
`/Satoshi:30.99.0(utreexo)/`. This identifies the experimental build independently of the service
bits described below.

On mainnet and default signet, indexing from genesis must pass the pinned compatibility
checkpoint before proof serving is enabled. A block-hash, leaf-count, or root mismatch stops the
index instead of allowing it to serve an incompatible Forest. Startup beyond the checkpoint
rechecks the immutable checkpoint record and its ancestor block hash. Custom signets, testnet3,
testnet4, and regtest currently have no non-genesis compatibility checkpoint and report that no
gate is required.

The bridge stores each indexed block's canonical deletion targets, sibling hashes, and full
committed deletion leaves. It exposes:

- `getutreexoinfo` for mode, sync, Forest tip, Stump, and retention status;
- `getutreexoassumestate` for a canonical compact-node bootstrap manifest;
- `dumputreexoassumestate` for an atomic JSON manifest export;
- `getutreexoroots` for the Stump after an active-chain block;
- `getutreexoproof` for a retained block proof and full deletion leaves;
- `getutreexotxproof` for a proof of a raw transaction's confirmed inputs, with unconfirmed
  inputs explicitly marked and the fixed-row position of every sibling hash; and
- `verifyutreexoproof` for bounded independent proof verification and Stump updates.

Accumulator hashes in these RPCs are hex encoded in serialization order. User-facing block
hashes and transaction IDs retain Bitcoin's usual display order. Block proof consumers derive
addition hashes from the Bitcoin block; additions are not a new Bitcoin block commitment.

### AssumeUtreexo export

`getutreexoassumestate [blockhash_or_height]` exports the Stump after an active-chain block.
The default is tip minus six. `dumputreexoassumestate path [blockhash_or_height]` writes the
same JSON atomically, resolves relative paths inside the network data directory, and refuses to
overwrite either a completed or incomplete file.

Export is available only in synchronized bridge or archive mode after the compatibility
checkpoint is verified and record mode has finished. A bridge snapshot is rejected if any block
after it has already fallen outside the guaranteed 288-proof window. The manifest identifies the
available proof range so a consumer can reject stale data before beginning synchronization.

The `state_id` is tagged SHA-512/256 over the trust-critical fields. Its canonical preimage is:

| Field | Encoding |
|---|---|
| Version | unsigned 32-bit little endian (`1`) |
| Network | one byte: main `0`, testnet3 `1`, signet `2`, regtest `3`, testnet4 `4` |
| Profile | one-byte length followed by printable ASCII bytes |
| Genesis block hash | 32 bytes in Bitcoin serialization order |
| Height | unsigned 32-bit little endian |
| Snapshot block hash | 32 bytes in Bitcoin serialization order |
| Chainwork | 32-byte unsigned integer, little endian |
| Stump | `NumLeaves`, root count, then ordered roots using the fixed-width format above |

The preimage is hashed using the `UtreexoAssumeStateV1` tag. JSON block hashes and chainwork use
their usual display order; accumulator roots and `state_id` use serialization-order hex. Network,
genesis, profile, height, block hash, chainwork, leaf count, and roots are therefore all committed.
Producer version and the live proof range are informational and deliberately excluded from the
stable identity.

The digest detects corruption and names the assumed state; it does not establish trust. A compact
consumer must pin the `state_id`, obtain it from a trusted publisher, or compare independent
producers. It must still validate the proof-of-work header chain and confirm that the snapshot
block is on its selected best-work chain. This manifest is sufficient for a proof consumer, not
for another proof-producing Core bridge, which also needs the complete Forest and leaf-position
index.

The public retention guarantee is the most recent 288 active-chain block proofs. Internally the
bridge keeps a second 288-block window so the advertised window remains available through a
reorganization as deep as Core's minimum retained block-data window. Proof lookup first requires
the requested block to be on the active chain and then replays the stored deletion proof and the
block's addition hashes against the parent Stump; inconsistent records are never returned.

`-utreexo=archive` keeps the same current Forest and RPC interface, but writes every block proof
to checksummed append-only `indexes/utreexo/proofs/uprNNNNN.dat` files. The index database stores
only the block-hash-to-position entries and the append cursor. Proof files rotate at 128 MiB and
preallocate in 16 MiB chunks. The proof file is flushed before the BaseIndex batch commits its
cursor. Startup truncates any uncommitted tail and removes files beyond that cursor, so interrupted
writes are replayed from Core's block and undo data. Each read authenticates its record checksum.

Archive mode must be built sequentially from genesis. Switching an already populated roots or
bridge index to archive fails closed because the historical proofs do not exist; restart with
`-reindex-utreexo` while the complete block and undo history is still available. Archive storage
is unbounded. Historical measurements from the draft protocol put proof data in the hundreds of
gigabytes, so a mainnet operator should budget roughly a terabyte for the proof archive in addition
to Core's blocks, chainstate, index database, and current Forest.

Bridge mode advertises Floresta's current experimental `NODE_UTREEXO` service bit (bit 12) and
serves any retained active-chain block proof. Archive mode additionally advertises
`NODE_UTREEXO_ARCHIVE` (bit 13) and serves historical proofs from genesis. As with `NODE_NETWORK`
during IBD, the bits describe the configured eventual role; `getuproof` requests are ignored until
the index is caught up to the validated active-chain tip and the compatibility checkpoint is
verified.

The pinned Floresta revision requires `NODE_UTREEXO_ARCHIVE` during initial block download and
selects `NODE_UTREEXO` peers for current block proofs. It can therefore follow new blocks from a
bridge after obtaining its initial state and history elsewhere; syncing it from scratch requires
archive mode. Core also implements the pinned utreexod
proof-carrying transaction producer protocol. For a `NODE_UTREEXO` peer, transaction inventory is
a normal `MSG_TX` item followed immediately by zero or more `MSG_UTREEXO_PROOF_HASH` items. Each
inventory hash packs four fixed-row leaf target positions as little-endian `uint64_t` values and
pads only the final hash with `UINT64_MAX`. Keeping the first item a normal transaction inventory
allows peers without a proof-carrying transaction decoder to continue normal relay.

A compact peer derives the sibling positions absent from its local Pollard and requests
`MSG_UTREEXO_TX` or `MSG_WITNESS_UTREEXO_TX`, followed immediately by packed proof-position items.
The `utreexotx` response uses the exact pinned utreexod order: CompactSize targets, CompactSize
sibling hashes, a witness transaction whose input indices encode confirmed/unconfirmed status in
their low bit, and one compact leaf for every confirmed input. Proof hashes are returned in the
requested-position order. An empty position list means every sibling is already cached and
therefore returns zero hashes; it is not a request for a full proof. A receiver with no cached
siblings requests every position reported as `proof_positions` by `getutreexotxproof`.

The pinned Floresta revision still has no `utreexotx` decoder or proof-aware mempool admission
path. An unmodified client can authenticate transaction inputs once they appear in a proof-backed
block, but it cannot authenticate a previously unseen transaction for pre-block mempool
admission. Core's transaction messages are validated against pinned utreexod production code;
using them for a Floresta mining mempool requires a coordinated Floresta implementation of that
consumer path.

The interoperable P2P messages are:

- `getuproof`: block hash, field mask, proof-hash bitmap, and leaf bitmap;
- `uproof`: block hash, selected sibling hashes, CompactSize targets, and compact deletion leaves;
- `utreexotx`: targets, requested sibling hashes, marked witness transaction, and confirmed leaves;
- BIP324 short message IDs 30, 29, and 34 respectively.

All request vectors and response counts have explicit bounds, unknown mask bits and trailing bytes
are rejected, responses larger than the pinned Floresta transport's 5,000,000-byte limit are not
sent, and each peer has a 64-request/second token bucket with a 256-request burst. Full scripts are
currently sent using Floresta's `Other` compact-leaf tag. This is always reconstructable; the four
script-type tags can be added later as a bandwidth optimization without changing leaf commitments.

`test/utreexo/floresta_compat.py --functional-config=<config.ini>` exercises both paths. It passes
a real Core-generated RPC proof to Floresta's production chain code, feeds a live `uproof` payload
through Floresta's production wire decoder, and starts the pinned unmodified `florestad` binary on
regtest with this Core node as its only peer. The test succeeds only after Floresta validates to
Core's tip and then validates one additional newly mined spending transaction using Core's block
proof. Passing `--utreexod-checker=<binary>` additionally decodes the live `utreexotx` with pinned
utreexod production code and independently derives its requested sibling positions.

The service bits and message assignments follow the currently pinned Floresta implementation and
remain experimental until the Utreexo BIPs stabilize. They must not be interpreted as a permanent
Bitcoin protocol allocation.
