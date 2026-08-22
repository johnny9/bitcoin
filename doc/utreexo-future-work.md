# Utreexo future work

This document records deferred performance and bootstrap work for the experimental
Utreexo bridge. None of these changes should be deployed into the active mainnet build
until the current implementation passes the confirmation gate below.

## Mainnet baseline

The following is a point-in-time observation from 2026-08-22. It is a benchmark baseline,
not a permanent resource estimate.

| Metric | Observed value |
| --- | ---: |
| Bitcoin Core validated tip | 963,637 |
| Utreexo index height | approximately 774,336 (80.36%) |
| Compatibility checkpoint | 939,969 |
| Forest mode | recording |
| Recent throughput | approximately 0.5 to 1.4 blocks/s |
| Whole-process CPU | approximately 78%, effectively one busy core |
| Whole-process resident memory | approximately 12.9 GiB |
| Forest database size | approximately 29 GB |
| Forest node-cache hit rate | approximately 90% |
| Forest write batches | 408,955 |
| Observed write stalls | 70 |
| LevelDB compaction reads | approximately 18.5 TB |
| LevelDB compaction writes | approximately 18.5 TB |
| Unavailable proof requests while gated | 205 |

The unavailable proof requests are expected. Proof serving remains disabled while the
Forest is recording, before the compatibility checkpoint is verified, and until the index
matches Core's validated active-chain tip.

The workload becomes slower as historical blocks become denser. At this observation point,
block-delta construction averaged about 4.8 ms while a record-mode block averaged about
889 ms in the Forest and about 908 ms end to end. Forest mutation therefore accounts for
almost all indexing latency.

The cumulative compaction byte counters are not equivalent to final database size or exact
physical device writes. They nevertheless show severe LSM write amplification: approximately
18.5 TB of compaction writes were reported for a database of about 29 GB. Database-size
telemetry can temporarily move in either direction while LevelDB compactions install and
remove table files.

## Confirmation gate

Keep the current binary and Forest unchanged until all of the following succeed:

1. Record the mainnet checkpoint block at height 939,969.
2. Complete the one-time `HashAll` pass.
3. Match the pinned checkpoint block hash, `NumLeaves`, and every ordered root.
4. Continue in normal proof-producing mode to Core's validated active-chain tip.
5. Observe `recording=false`, `checkpoint_verified=true`, `synced=true`, and
   `serving=true` from `getutreexoinfo`.
6. Generate and independently verify retained RPC and P2P block proofs.
7. Have the pinned Floresta implementation validate a new proof-backed spending block.
8. Cleanly restart Core and confirm the same Forest state and continued proof serving.
9. Preserve the known-good binary, metrics, and a recoverable snapshot of the completed
   Forest before testing a new storage implementation.

The optimization benchmark must use fixed block ranges or captured block deltas. Comparing
raw blocks per second from different historical eras is misleading because block transaction
density changes substantially.

## Performance plan

### 1. Deterministic benchmark and telemetry

Build a replay benchmark covering low-, medium-, and high-density historical ranges. Record:

- additions and deletions per second;
- Forest time per mutation;
- node and leaf reads and writes;
- cache hit rate and evictions;
- write batches, write stalls, and compaction bytes;
- peak and steady-state memory;
- clean restart, crash recovery, and reorg latency; and
- proof generation latency after the Forest is fully hashed.

Run the same trace with representative `-utreexocache` sizes so cache tuning is not confused
with an algorithm or storage-format improvement.

### 2. Bounded dirty overlay and multi-block flush

This is the first implementation target because it follows utreexod's bounded cached-write
model and can preserve the existing on-disk format.

- Keep modified nodes and leaf mappings in a memory-bounded dirty overlay.
- Coalesce repeated mutations across blocks instead of issuing a Forest database batch for
  every block.
- Maintain distinct logical and durable Forest tips.
- Flush on memory pressure, periodic index commits, chainstate durability barriers, clean
  shutdown, and explicit testing hooks.
- Keep in-memory undo for the dirty window and support reorgs before a flush.
- Publish the BaseIndex locator only after the corresponding Forest batch is durable.
- After a crash, replay the bounded gap from Core block and undo data.

The first performance objective is to reduce write-batch count and compaction amplification
by at least an order of magnitude without exceeding the configured cache budget. Exact roots,
proofs, recovery, and reorg behavior remain mandatory even if a speed target is missed.

### 3. Bounded processing pipeline

After multi-block durability is correct, introduce the producer pipeline demonstrated by
utreexod:

```text
block and undo loading
        -> delta construction and leaf hashing
        -> ordered Forest recording
        -> batched persistence and proof storage
```

The Forest mutation stage remains sequential. Bounded queues allow block reading, hashing,
and storage to overlap without unbounded RAM growth. Reorg, commit, shutdown, and checkpoint
transitions are explicit drain barriers. The combined overlay and pipeline target is at least
twice the baseline throughput on the same fixed trace.

### 4. Storage format v2

Only pursue a format change if the benchmark still identifies topology storage as the
dominant cost after batching and pipelining.

- Store fixed-size node records in segmented positional flat files keyed by stable numeric ID.
- Use direct offsets for node access and eliminate LSM compaction for node records.
- Keep a checksummed WAL for modified node ranges and metadata publication.
- Retain a database or purpose-built bounded index for leaf-hash-to-node lookup.
- Pre-size or bulk-build the leaf-position index when an expected checkpoint size is known.
- Provide an explicit format version and either a tested migration or a required bounded
  Utreexo reindex.

### 5. Experimental bootstrap construction

A later research track may record additions and deletions sequentially and construct the
proof-producing Forest in bulk near an AssumeUtreexo checkpoint. This may use utreexod's TTL
or swiftsync techniques. It is not an exact copy of an existing producer path and must not
replace the lower-risk batching work without independent benchmarks and recovery design.

## AssumeUtreexo state export

An AssumeUtreexo state for a compact consumer is a small Stump manifest, not a copy of the
full proof-producing Forest. It contains the state needed to begin validation after a named
block:

- format name and version;
- network and genesis block hash;
- compatibility profile identifier;
- snapshot height and active-chain block hash;
- chainwork at the snapshot block;
- `NumLeaves` and ordered roots in the profile's serialization order;
- producer build metadata;
- available proof mode and first/last proof heights; and
- a canonical state identifier or checksum over the committed manifest fields.

A checksum detects corruption but does not make the assumed state trustworthy. A consumer
must pin the manifest digest, obtain it from a trusted publisher, or compare independent
sources. It must also download and validate the proof-of-work header chain and confirm that the
snapshot block belongs to its selected best chain.

### Core producer interface

The proposed RPC interface is:

- `getutreexoassumestate [blockhash_or_height]` to return the canonical manifest; and
- `dumputreexoassumestate path [blockhash_or_height]` to write it atomically.

Export is permitted only when the checkpoint is verified, the index is synchronized and not
recording, and the selected block belongs to the active chain. Bridge mode should default to a
recent confirmed block, such as tip minus six, and reject a state whose following proofs are
already outside its 288-block retention window. Archive mode may export any height for which it
can serve the complete following proof history.

### Floresta consumer interface

The pinned unmodified `florestad` accepts only its hardcoded AssumeUtreexo state. Its libraries
already expose a programmatic `AssumeUtreexoValue`, but its daemon has no arbitrary manifest
input. A small consumer change should add:

```text
florestad --assume-utreexo-file=/path/state.json
```

The importer must bound all fields, validate network/profile/root structure and checksum,
require a new or explicitly compatible datadir, download the header chain, and reject the
state unless its block is on the selected best-work chain. It then uses the existing assumed
chainstate path and requests `getuproof`/`uproof` for every subsequent block.

This recent-state import solves an important bridge limitation. The pinned mainnet Floresta
checkpoint at 939,969 will eventually be far outside Core bridge mode's 288-proof window. An
unmodified fresh client needs archive peers for that gap. A recent exported state lets a fresh
client sync exclusively from a bridge while remaining within its retained proof range.

### Export/import acceptance test

1. Export a state near the Core tip.
2. Start Floresta with an empty datadir and the exported manifest.
3. Use the Core bridge as its only peer.
4. Validate the header chain, assumed block, and all proof-backed blocks to Core's tip.
5. Validate a new block containing a spend.
6. Restart Floresta and continue from the persisted Stump.
7. Follow a shallow reorg above the assumed block.
8. Reject a wrong network, profile, block hash, `NumLeaves`, root, checksum, or orphaned block.
9. Reject a stale bridge snapshot with a clear proof-retention error.

Fast-syncing another proof-serving Core bridge is a separate problem. That requires a full
Forest snapshot containing node records, the leaf-position index, metadata, and a jointly
committed recovery marker. The small AssumeUtreexo manifest is sufficient only for compact
proof-consuming validation.

## Correctness gates for every retained change

- identical compatibility-profile leaf hashes;
- identical mainnet checkpoint `NumLeaves` and ordered roots;
- differential Forest and Stump transitions against pinned Floresta and utreexod;
- restart and crash injection at every new durability boundary;
- reorgs while changes are dirty or pipeline work is queued;
- strict enforcement of configured memory and queue bounds;
- unchanged RPC and P2P proof encoding;
- retained-proof and archive behavior across restart and reorg; and
- end-to-end proof-backed validation with pinned Floresta.
