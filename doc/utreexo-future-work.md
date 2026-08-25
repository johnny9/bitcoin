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

A later 2026-08-24 sample at height 852,612 showed the same trend worsening as the live set
grew: approximately 45 GiB on disk, 498,452 Forest write batches, 21.8 TiB of cumulative
LevelDB compaction writes, an approximately 87% recent node-cache hit rate, and 0.14 to 0.52
blocks/s over the sampled intervals. A representative block spent about 4.64 seconds in
Forest mutation but only about 20 milliseconds submitting its database batch. The excessive
writes matter for endurance, compaction, and background I/O, while uncached topology and leaf
lookups remain the immediate foreground latency bottleneck. The first candidate must therefore
address write coalescing and read locality together.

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

## Build now, deploy after confirmation

Development and low-impact validation may proceed while the current mainnet process continues
unchanged. The candidate must be built in the workspace and must not replace
`/usr/local/bin/bitcoind`, alter the active configuration, or open the active Forest. Avoid
mainnet-sized replay and cold-cache I/O benchmarks on the same device while the baseline is
syncing; deterministic unit tests and small temporary stores are acceptable.

Implement the first candidate in this order:

1. Add the deterministic replay harness, stable state digest, and machine-readable benchmark
   output before changing persistence behavior.
2. Add a format-preserving bounded dirty overlay, disabled by default in production builds or
   gated by an explicitly experimental option.
3. Add a bounded leaf-position cache and the tiered/scan-resistant node-cache instrumentation.
4. Add logical-versus-durable-tip telemetry, overlay high-water marks, flush reasons,
   coalesced-write counts, recovery-replay counts, and per-tier cache statistics.
5. Pass fast optimization Gates A and B while the baseline runs. Prepare, but do not run, the
   mainnet snapshot benchmark.
6. Complete the mainnet confirmation gate with the original binary, preserve its artifacts,
   and only then run Gates C and D and consider installing the candidate.

Matching the checkpoint after `HashAll` is the minimum evidence that record-mode construction
is compatible. The default cutover gate remains the complete confirmation gate because syncing
to tip, serving proofs, restarting, and an independent Floresta validation exercise paths that
the checkpoint alone does not.

### First candidate implementation status

The format-preserving first candidate is now implemented behind disabled-by-default
`-utreexowriteback` and `-utreexoleafcache` options. It includes:

- one coherent logical overlay for nodes, leaf mappings, tombstones, metadata, recording state,
  and per-block undo;
- cross-block write coalescing and in-window reorgs, with synchronous BaseIndex commit barriers;
- a bounded positive/negative leaf-position cache and scan-resistant `HashAll` reads that bypass
  the normal node cache;
- logical, flushed, and durable tip telemetry, peak/budget bytes, flush reasons, coalesced writes,
  outputs created and spent before persistence, and startup rewind/replay counters;
- deterministic randomized replay tests against the in-memory Forest, dirty and persisted proof
  checks, flush/restart/reorg/crash-recovery coverage, and buffered pinned-Floresta vectors; and
- `utreexo_replay_bench`, which emits one JSON record containing the trace checksum, configuration,
  source and storage versions, throughput, state digest and roots, memory, cache, overlay, database,
  write, and compaction measurements.

Example local comparison (use identical arguments other than cache policy):

```sh
build-utreexo/bin/utreexo_replay_bench \
  -blocks=5000 -seed=1 -cache=1024 -verify=1
build-utreexo/bin/utreexo_replay_bench \
  -blocks=5000 -seed=1 -cache=1024 -writeback=128 -leafcache=64 -verify=1
```

The two records must have identical `trace_checksum`, `state_digest`, `num_leaves`, and ordered
`roots`. This provides the implementation needed to run Gates A and B; it does not authorize
mainnet cutover. Disk-full/fault injection, fixed mainnet snapshot Gates C and D, a protected 2Q
node tier, and the bounded processing pipeline remain pending in the order described below.

### Cutover and rollback runbook

Before cutover:

1. Capture `getutreexoinfo`, `getindexinfo`, `getblockchaininfo`, `getnetworkinfo`, checkpoint
   logs, recent performance logs, database sizes, the installed binary digest/version, source
   revision, and a redacted copy of the effective configuration.
2. Select and test the snapshot mechanism in advance. Use a clean shutdown or an atomic
   filesystem/LVM snapshot; an ordinary copy of a live LevelDB is not a backup.
3. After a clean shutdown, preserve the complete Utreexo index directory, including the
   BaseIndex database, Forest database, recent-proof records, and archive cursor/files when
   applicable. Record checksums and perform a restore drill against a separate datadir.
4. Benchmark the old and candidate binaries against separate copies of the same snapshot and
   fixed following block range. Never give two processes write access to one Forest.
5. Require the candidate to open the existing format without migration, resume at the same
   durable height, reproduce the baseline state/proofs, and cleanly flush within the service's
   shutdown timeout.
6. Keep the old binary and snapshot until the candidate has completed restart, reorg, proof
   service, and Floresta soak tests. A rollback must require only a clean candidate flush and
   binary replacement, not a Utreexo reindex.

If SSD health or another operational emergency motivates an earlier cutover, preserve a
pre-change snapshot and require the checkpoint match plus Gates A through C first. Treat this
as an explicit exception: it produces a mixed-implementation mainnet run and does not satisfy
the unchanged-baseline confirmation gate.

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

The harness should have three inputs, all carrying a format version, compatibility-profile
identifier, deterministic seed, and checksum:

- a small generated trace for unit tests and sub-minute local iteration;
- a medium generated trace with a realistic live-set size and spend-age distribution for
  cache-policy and write-coalescing comparisons; and
- fixed mainnet block-delta ranges paired with read-only snapshots of the Forest at each
  range's parent block for realistic disk benchmarks.

Where the filesystem supports reflinks, clone the mainnet starting snapshot rather than copy
it. Never benchmark a candidate against the only known-good Forest. Report warm-cache and
cold-process results separately, and do not compare a warm candidate with a cold baseline.
Normalize results by additions, deletions, and node mutations as well as by block, because
block density varies substantially.

Add a benchmark executable that emits one stable JSON record per run. At minimum it should
include the source revision, storage-format version, scenario and seed, cache configuration,
wall and CPU time, peak RSS, node and leaf reads/writes, cache hits/evictions, dirty-overlay
high-water mark, flush counts and latency percentiles, LevelDB compaction bytes and stalls,
final state digest, `NumLeaves`, and ordered roots. Keep the raw results so later changes can
be compared against the original baseline rather than a recollection of it.

Also record the logical and durable heights, maximum gap between them, each flush trigger,
write operations eliminated by coalescing, outputs created and spent without reaching disk,
recovery blocks replayed, and cache results separated by node, leaf map, proof, and scan
traffic. Report managed cache/overlay bytes separately from allocator overhead, process RSS,
filesystem page cache, and swap so memory-budget claims remain meaningful.

### 2. Tiered hot/cold Forest

The desired design is not simply "new leaves in RAM and old leaves on disk." A surviving old
leaf can still move or acquire different ancestors as neighboring leaves are deleted, while a
new output can remain unspent indefinitely. Age is useful only as a weak admission hint. The
authoritative state must remain exact and recoverable on disk.

Use one enforced memory budget divided among these tiers:

- **Pinned structure:** roots, upper tree rows, current metadata, and state needed to publish
  a proof are never evicted. The upper rows are small and are touched disproportionately.
- **Dirty write-back overlay:** modified node records, leaf mappings, tombstones, and undo for
  the unflushed block window remain resident until a durable flush.
- **Protected hot set:** repeatedly read or mutated clean records are retained using a
  scan-resistant policy such as segmented LRU/2Q or TinyLFU admission rather than a single
  LRU queue.
- **Probationary set:** new and first-seen records receive bounded temporary residency. A
  second access or mutation promotes them; one-pass scans do not displace the protected set.
- **Cold store:** clean lower-tree nodes and leaf-hash-to-node mappings remain available from
  disk. Bloom filters should avoid unnecessary negative reads.

Detect `HashAll`, verification, and other sequential walks and give them a separate scan
window or bypass normal admission. Add a dedicated leaf-position cache because the current
implementation sends every base leaf lookup to LevelDB. Use a compact/open-addressed cache
representation rather than budgeting approximately 256 bytes for every serialized 57-byte
node. Cache policy changes must never change roots, proof bytes, node identity, or persistence
semantics.

Evaluate policies from recorded access traces before integrating them. Compare plain LRU,
segmented LRU/2Q, and TinyLFU-style admission at identical byte budgets. Report hit rate
separately for node reads, leaf lookups, mutations, proof generation, and sequential scans;
one aggregate hit rate can hide a regression in the latency-critical path.

### 3. Bounded dirty overlay and multi-block flush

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

The first overlay must retain the current Forest key encoding and format version. Existing
databases must open without migration, and a fully flushed database must remain readable by
the previous binary. The overlay may use a checksummed sidecar WAL, but the old binary must be
able to ignore an incomplete sidecar and resume from matching durable Forest and BaseIndex
markers. The total of LevelDB cache, clean node cache, leaf cache, dirty records, tombstones,
in-memory undo, and allocator allowance must remain within the configured Forest budget.

Recent bridge proofs and archive proof-file cursors participate in the same durability
boundary. Proof serving must read one coherent logical state while indexing, flushing, or
rewinding occurs; it must never combine a logical-tip Forest with a proof or parent Stump from
the durable tip. A request racing a tip change may retry or return unavailable, but may not
return a mixed proof.

The first performance objective is to reduce write-batch count and compaction amplification
by at least an order of magnitude without exceeding the configured cache budget. Exact roots,
proofs, recovery, and reorg behavior remain mandatory even if a speed target is missed.

### 4. Bounded processing pipeline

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

### 5. Flat-file storage successor

Only pursue a format change if the benchmark still identifies topology storage as the
dominant cost after batching and pipelining.

- Store fixed-size node records in segmented positional flat files keyed by stable numeric ID.
- Use direct offsets for node access and eliminate LSM compaction for node records.
- Keep a checksummed WAL for modified node ranges and metadata publication.
- Retain a database or purpose-built bounded index for leaf-hash-to-node lookup.
- Pre-size or bulk-build the leaf-position index when an expected checkpoint size is known.
- Provide an explicit format version and either a tested migration or a required bounded
  Utreexo reindex.

### 6. Experimental bootstrap construction

A later research track may record additions and deletions sequentially and construct the
proof-producing Forest in bulk near an AssumeUtreexo checkpoint. This may use utreexod's TTL
or swiftsync techniques. It is not an exact copy of an existing producer path and must not
replace the lower-risk batching work without independent benchmarks and recovery design.

## Findings from the roadmap audit

The previous plans remain compatible, but the following work must not be lost between the
bridge validation, performance, and fast-sync tracks.

### Operational failure coverage

In addition to process-kill injection, test disk-full, short/failed writes, read errors,
corrupt or truncated sidecar WAL records, memory-pressure flushes, and shutdown during a
flush. Every failure must leave the published BaseIndex locator at a recoverable durable state,
fail proof service closed, and emit a specific diagnostic. Bound the maximum dirty gap by both
memory and the availability of Core block/undo data required to replay it.

Exercise reorgs below, exactly at, and beyond the dirty window. Test concurrent RPC and P2P
proof requests during append, flush, checkpoint finalization, and rewind. Add an invariant that
the configured memory limit is respected under adversarial churn and not merely under the
expected mainnet spend-age distribution.

### Floresta deployment boundary

An unmodified pinned Floresta validates confirmed transaction inputs when it receives a block
and Core's `uproof`; it does not decode proof-carrying transactions or admit them to its mempool.
Also, a fresh unmodified mainnet Floresta cannot sync solely from a current bridge once its
hardcoded checkpoint is outside the bridge's 288-proof window. The mainnet confirmation test
must therefore use an already synchronized Floresta state or obtain its history from an archive
peer, then isolate Core as the source for newly mined blocks and proofs.

The AssumeUtreexo export/import work below solves recent-state bootstrap only after a small
Floresta importer is added. Proof-aware Floresta mempool admission is a separate consumer change;
Core's utreexod-compatible transaction proof producer and decoder oracle do not make the pinned
Floresta daemon support that path.

### Deferred compact-state Core track

Compact-state Core remains separate from the bridge and storage optimization. It should begin
only after the bridge serves independently verified proofs. The prototype should authenticate
confirmed inputs against a Stump, populate a proof-backed `CCoinsView`, and call Core's ordinary
block validation rather than duplicate consensus checks.

The plan still has three unresolved prerequisites: exact BIP30 non-membership handling,
Stump-based reorg/disconnect semantics, and an explicit AssumeUtreexo/background-validation
trust model. Proof-aware mempool admission and mining come afterward, with proofs stored as
wtxid-keyed sidecars. None of this work belongs in the format-preserving Forest optimization
candidate.

## Fast optimization loop

Every optimization should pass the same sequence. The early stages are deliberately small so
most mistakes are found without rebuilding a mainnet Forest.

### Gate A: seconds-long deterministic tests

Run after each edit and target completion in under one minute:

1. Replay small fixed traces through the existing in-memory Forest, the current disk store,
   and the candidate store.
2. Compare `NumLeaves`, ordered roots, generated proof bytes, verified deletions, and a
   test-only digest over sorted nodes, leaf mappings, metadata, and tombstones after every
   transition.
3. Exercise cache capacities of zero, one entry, exact boundary sizes, and forced eviction on
   every access.
4. Cover duplicate additions, delete-and-readd, same-block spends, empty and power-of-two
   transitions, dirty reads, tombstone shadowing, and flush immediately before and after every
   operation.
5. Use deterministic randomized state-machine tests with the seed printed on failure so a
   failure becomes a permanent regression fixture.

Correctness is binary at this gate: no root-only comparison is sufficient. Matching roots
could conceal a broken leaf-position index that later prevents proof generation.

### Gate B: pre-commit functional suite

Run medium traces and the existing Utreexo unit/functional tests, targeting minutes rather
than hours. Add a shadow mode in the replay harness that applies each block delta to the
unchanged store and candidate backend, then compares their observable state. Generate proofs
for all leaves in small scenarios and deterministic samples in medium scenarios, and verify
each proof against both backends' parent Stump.

For write-back changes, inject a stop at every durability boundary: before WAL creation,
after WAL data, during node and leaf-map persistence, before and after metadata publication,
and during WAL cleanup. Reopen the candidate and require it either to recover to the last
durable tip or replay the bounded gap. Also test reorg depths below, exactly at, and above the
dirty-window boundary, plus shutdown and checkpoint transition with queued work.

### Gate C: fixed realistic I/O benchmark

Run the candidate and baseline from separate reflinked copies of the same mainnet starting
snapshot. Use the same block-delta range, explicit cache size, process state, and storage
device. Run short repetitions to estimate variance before a longer trial. Reject results when
background load makes the comparison noisy instead of selecting the favorable run.

The initial acceptance targets are:

- identical final and sampled intermediate state and proofs;
- peak managed memory at or below the configured budget, with separately reported allocator
  and process overhead;
- at least 10x fewer Forest commit batches and substantially lower compaction bytes for the
  dirty-overlay change;
- no regression in restart, reorg, checkpoint-finalization, or proof-serving latency; and
- at least 2x end-to-end throughput for the combined overlay and bounded pipeline on the same
  fixed trace.

Performance targets are ranking gates, not correctness exceptions. A candidate that misses a
speed target may be redesigned; a candidate that diverges once is rejected.

### Gate D: mainnet shadow and soak

Only after Gates A through C pass, run the candidate against copies of real mainnet data. Do
not alter the confirmed baseline Forest. Compare roots at every block, sample proofs, force
clean and unclean restarts, and exercise a controlled reorg before allowing the candidate to
serve proofs. Preserve the exact binary, configuration, benchmark JSON, and starting/ending
state digests for every candidate that reaches this gate.

To keep iteration fast, make the storage backend and cache policy selectable only in test or
experimental builds and use a distinct database directory and format marker. The default
backend remains unchanged until a candidate passes all four gates and the mainnet confirmation
gate.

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
- disk-full, failed-write, corrupt-WAL, and interrupted-flush recovery;
- reorgs while changes are dirty or pipeline work is queued;
- coherent RPC and P2P proof behavior during concurrent append, flush, and rewind;
- strict enforcement of configured memory and queue bounds;
- matching logical Forest, durable Forest, BaseIndex, and proof-store commit identities;
- backward opening and rollback of a fully flushed format-preserving candidate store;
- unchanged RPC and P2P proof encoding;
- retained-proof and archive behavior across restart and reorg; and
- end-to-end proof-backed validation with pinned Floresta.
