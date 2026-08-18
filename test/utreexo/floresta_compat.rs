// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

use std::env;
use std::fs;
use std::str::FromStr;

use bitcoin::consensus::{self, Encodable};
use bitcoin::hashes::Hash as _;
use bitcoin::hashes::sha256;
use bitcoin::{Amount, Block, BlockHash, Network, OutPoint, ScriptBuf, TxOut, Txid};
use floresta_chain::{ChainParams, LeafData};
use floresta_chain::pruned_utreexo::consensus::Consensus;
use floresta_wire::block_proof::UtreexoProof;
use rustreexo::mem_forest::MemForest;
use rustreexo::node_hash::{AccumulatorHash, BitcoinNodeHash};
use rustreexo::proof::Proof;
use rustreexo::stump::Stump;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Deserialize)]
struct ScriptRepeat {
    byte: String,
    count: usize,
}

#[derive(Debug, Deserialize)]
struct TestVector {
    name: String,
    block_hash: String,
    txid: String,
    vout: u32,
    height: u32,
    coinbase: bool,
    amount: u64,
    script_pub_key: Option<String>,
    script_repeat: Option<ScriptRepeat>,
    unspendable: bool,
    serialized_size: usize,
    serialized_sha256: String,
    serialized: Option<String>,
    leaf_hash: String,
}

#[derive(Debug, Deserialize)]
struct ParentVector {
    left: String,
    right: String,
    parent: String,
}

#[derive(Debug, Deserialize)]
struct InsertionVector {
    leaf_preimages: Vec<u8>,
    expected_roots: Vec<String>,
    floresta_serialized: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ProofVector {
    num_leaves: u64,
    roots: Vec<String>,
    targets: Vec<u64>,
    target_preimages: Vec<u8>,
    proof_hashes: Vec<String>,
    expected: bool,
}

#[derive(Debug, Deserialize)]
struct DeletionVector {
    leaf_preimages: Vec<u8>,
    target_values: Vec<u64>,
    proof_hashes: Vec<String>,
    expected_roots: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct StumpVectors {
    profile: String,
    floresta_commit: String,
    insertion_tests: Vec<InsertionVector>,
    proof_tests: Vec<ProofVector>,
    deletion_tests: Vec<DeletionVector>,
}

#[derive(Debug, Deserialize)]
struct CheckpointVector {
    network: String,
    height: u32,
    block_hash: String,
    num_leaves: u64,
    roots: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct CheckpointVectors {
    profile: String,
    floresta_commit: String,
    checkpoints: Vec<CheckpointVector>,
}

#[derive(Debug, Serialize)]
struct DifferentialVector {
    parent_num_leaves: u64,
    parent_roots: Vec<String>,
    targets: Vec<u64>,
    proof_hashes: Vec<String>,
    deletions: Vec<String>,
    additions: Vec<String>,
    expected_num_leaves: u64,
    expected_roots: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct BridgeState {
    num_leaves: u64,
    roots: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct BridgeProof {
    targets: Vec<u64>,
    hashes: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct BridgeLeaf {
    blockhash: String,
    txid: String,
    vout: u32,
    height: u32,
    coinbase: bool,
    header_code: u32,
    amount: u64,
    script_pub_key: String,
    leaf_hash: String,
}

#[derive(Debug, Deserialize)]
struct BridgeResponse {
    blockhash: String,
    height: u32,
    parent_state: BridgeState,
    state: BridgeState,
    proof: BridgeProof,
    leaf_data: Vec<BridgeLeaf>,
}

#[derive(Debug, Deserialize)]
struct BridgeFixture {
    block: String,
    response: BridgeResponse,
}

#[derive(Debug, Deserialize)]
struct WireProofFixture {
    response_hex: String,
    block_hash: String,
    targets: Vec<u64>,
    proof_hashes: Vec<String>,
    leaf_count: usize,
}

fn hash_preimage(preimage: u8) -> BitcoinNodeHash {
    BitcoinNodeHash::from(sha256::Hash::hash(&[preimage]).to_byte_array())
}

fn parse_hashes(hashes: &[String]) -> Result<Vec<BitcoinNodeHash>, String> {
    hashes
        .iter()
        .map(|hash| BitcoinNodeHash::from_str(hash).map_err(|error| error.to_string()))
        .collect()
}

fn hash_strings(hashes: &[BitcoinNodeHash]) -> Vec<String> {
    hashes
        .iter()
        .map(|hash| {
            if hash.is_empty() {
                "0000000000000000000000000000000000000000000000000000000000000000"
                    .to_owned()
            } else {
                hash.to_string()
            }
        })
        .collect()
}

fn decode_script(test: &TestVector) -> Result<Vec<u8>, String> {
    match (&test.script_pub_key, &test.script_repeat) {
        (Some(script), None) => hex::decode(script).map_err(|error| error.to_string()),
        (None, Some(repeat)) => {
            let byte = hex::decode(&repeat.byte).map_err(|error| error.to_string())?;
            if byte.len() != 1 {
                return Err(format!("{}: script_repeat.byte must contain one byte", test.name));
            }
            Ok(vec![byte[0]; repeat.count])
        }
        _ => Err(format!(
            "{}: exactly one of script_pub_key or script_repeat is required",
            test.name
        )),
    }
}

fn check_vector(test: TestVector) -> Result<(), String> {
    let script = decode_script(&test)?;
    let leaf = LeafData {
        block_hash: BlockHash::from_str(&test.block_hash).map_err(|error| error.to_string())?,
        prevout: OutPoint {
            txid: Txid::from_str(&test.txid).map_err(|error| error.to_string())?,
            vout: test.vout,
        },
        header_code: (test.height << 1) | u32::from(test.coinbase),
        utxo: TxOut {
            value: Amount::from_sat(test.amount),
            script_pubkey: ScriptBuf::from_bytes(script),
        },
    };

    let mut serialized = Vec::new();
    leaf.block_hash
        .consensus_encode(&mut serialized)
        .map_err(|error| error.to_string())?;
    leaf.prevout
        .consensus_encode(&mut serialized)
        .map_err(|error| error.to_string())?;
    leaf.header_code
        .consensus_encode(&mut serialized)
        .map_err(|error| error.to_string())?;
    leaf.utxo
        .consensus_encode(&mut serialized)
        .map_err(|error| error.to_string())?;

    if serialized.len() != test.serialized_size {
        return Err(format!(
            "{}: serialized size {}, expected {}",
            test.name,
            serialized.len(),
            test.serialized_size
        ));
    }

    let serialized_sha256 = sha256::Hash::hash(&serialized).to_byte_array();
    if hex::encode(serialized_sha256) != test.serialized_sha256 {
        return Err(format!("{}: serialized SHA-256 mismatch", test.name));
    }
    if let Some(expected) = test.serialized
        && hex::encode(&serialized) != expected
    {
        return Err(format!("{}: serialized bytes mismatch", test.name));
    }

    let leaf_hash = leaf._get_leaf_hashes().to_byte_array();
    if hex::encode(leaf_hash) != test.leaf_hash {
        return Err(format!("{}: leaf hash mismatch", test.name));
    }
    if Consensus::is_unspendable(&leaf.utxo.script_pubkey) != test.unspendable {
        return Err(format!("{}: unspendable classification mismatch", test.name));
    }

    Ok(())
}

fn check_parent(test: ParentVector) -> Result<(), String> {
    let left: [u8; 32] = hex::decode(&test.left)
        .map_err(|error| error.to_string())?
        .try_into()
        .map_err(|_| "parent left hash must contain 32 bytes".to_owned())?;
    let right: [u8; 32] = hex::decode(&test.right)
        .map_err(|error| error.to_string())?
        .try_into()
        .map_err(|_| "parent right hash must contain 32 bytes".to_owned())?;
    let parent = BitcoinNodeHash::parent_hash(
        &BitcoinNodeHash::Some(left),
        &BitcoinNodeHash::Some(right),
    );
    if parent.to_string() != test.parent {
        return Err("accumulator parent hash mismatch".to_owned());
    }
    Ok(())
}

fn check_stump_vectors(path: &str) -> Result<usize, String> {
    let fixture = fs::read_to_string(path).map_err(|error| error.to_string())?;
    let mut containers: Vec<StumpVectors> =
        serde_json::from_str(&fixture).map_err(|error| error.to_string())?;
    if containers.len() != 1 {
        return Err("Stump fixture must contain exactly one vector set".to_owned());
    }
    let vectors = containers.remove(0);
    if vectors.profile != "rustreexo-0.6.0" {
        return Err("Stump fixture has an unexpected compatibility profile".to_owned());
    }
    if vectors.floresta_commit != "4056f7ec9d1f3788be26c46996155ec2101e7774" {
        return Err("Stump fixture has an unexpected Floresta revision".to_owned());
    }

    let insertion_count = vectors.insertion_tests.len();
    for test in vectors.insertion_tests {
        let additions: Vec<_> = test.leaf_preimages.into_iter().map(hash_preimage).collect();
        let (stump, _) = Stump::new()
            .modify(&additions, &[], &Proof::default())
            .map_err(|error| error.to_string())?;
        if hash_strings(&stump.roots) != test.expected_roots {
            return Err("Stump insertion roots mismatch".to_owned());
        }
        if let Some(expected) = test.floresta_serialized {
            let mut serialized = Vec::new();
            stump
                .serialize(&mut serialized)
                .map_err(|error| error.to_string())?;
            if hex::encode(serialized) != expected {
                return Err("Stump serialization mismatch".to_owned());
            }
        }
    }

    let proof_count = vectors.proof_tests.len();
    for test in vectors.proof_tests {
        let stump = Stump {
            leaves: test.num_leaves,
            roots: parse_hashes(&test.roots)?,
        };
        let proof = Proof::new(test.targets, parse_hashes(&test.proof_hashes)?);
        let deletions: Vec<_> = test
            .target_preimages
            .into_iter()
            .map(hash_preimage)
            .collect();
        let verified = stump
            .verify(&proof, &deletions)
            .map_err(|error| error.to_string())?;
        if verified != test.expected {
            return Err("Stump proof result mismatch".to_owned());
        }
    }

    let deletion_count = vectors.deletion_tests.len();
    for test in vectors.deletion_tests {
        let leaves: Vec<_> = test.leaf_preimages.into_iter().map(hash_preimage).collect();
        let (stump, _) = Stump::new()
            .modify(&leaves, &[], &Proof::default())
            .map_err(|error| error.to_string())?;
        let deletions: Vec<_> = test
            .target_values
            .iter()
            .map(|target| {
                leaves
                    .get(*target as usize)
                    .copied()
                    .ok_or_else(|| "deletion target is outside the leaf vector".to_owned())
            })
            .collect::<Result<_, _>>()?;
        let proof = Proof::new(test.target_values, parse_hashes(&test.proof_hashes)?);
        let (updated, _) = stump
            .modify(&[], &deletions, &proof)
            .map_err(|error| error.to_string())?;
        if hash_strings(&updated.roots) != test.expected_roots {
            return Err("Stump deletion roots mismatch".to_owned());
        }
    }

    Ok(insertion_count + proof_count + deletion_count)
}

fn check_checkpoint_vectors(path: &str) -> Result<usize, String> {
    let fixture = fs::read_to_string(path).map_err(|error| error.to_string())?;
    let mut containers: Vec<CheckpointVectors> =
        serde_json::from_str(&fixture).map_err(|error| error.to_string())?;
    if containers.len() != 1 {
        return Err("checkpoint fixture must contain exactly one vector set".to_owned());
    }
    let vectors = containers.remove(0);
    if vectors.profile != "floresta-4056f7ec"
        || vectors.floresta_commit != "4056f7ec9d1f3788be26c46996155ec2101e7774"
    {
        return Err("checkpoint fixture has an unexpected compatibility profile".to_owned());
    }

    let count = vectors.checkpoints.len();
    for test in vectors.checkpoints {
        let network = match test.network.as_str() {
            "bitcoin" => Network::Bitcoin,
            "signet" => Network::Signet,
            _ => return Err(format!("unsupported checkpoint network: {}", test.network)),
        };
        let checkpoint = ChainParams::get_assume_utreexo(network);
        if checkpoint.height != test.height
            || checkpoint.block_hash.to_string() != test.block_hash
            || checkpoint.leaves != test.num_leaves
            || hash_strings(&checkpoint.roots) != test.roots
        {
            return Err(format!("{} checkpoint differs from Floresta", test.network));
        }
    }
    Ok(count)
}

fn generated_hash(sequence: u64) -> BitcoinNodeHash {
    BitcoinNodeHash::from(sha256::Hash::hash(&sequence.to_le_bytes()).to_byte_array())
}

fn next_random(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

fn record_transition(
    forest: &mut MemForest,
    stump: &mut Stump,
    deletions: &[BitcoinNodeHash],
    additions: &[BitcoinNodeHash],
    output: &mut Vec<DifferentialVector>,
) -> Result<(), String> {
    let proof = if deletions.is_empty() {
        Proof::default()
    } else {
        forest.prove(deletions)?
    };
    let parent_num_leaves = stump.leaves;
    let parent_roots = hash_strings(&stump.roots);
    let (updated, _) = stump
        .modify(additions, deletions, &proof)
        .map_err(|error| error.to_string())?;

    output.push(DifferentialVector {
        parent_num_leaves,
        parent_roots,
        targets: proof.targets.clone(),
        proof_hashes: hash_strings(&proof.hashes),
        deletions: hash_strings(deletions),
        additions: hash_strings(additions),
        expected_num_leaves: updated.leaves,
        expected_roots: hash_strings(&updated.roots),
    });

    forest.modify(additions, deletions)?;
    let forest_roots: Vec<_> = forest
        .get_roots()
        .iter()
        .map(|root| root.get_data())
        .collect();
    if forest.leaves != updated.leaves || forest_roots != updated.roots {
        return Err("MemForest and Stump diverged while generating vectors".to_owned());
    }
    *stump = updated;
    Ok(())
}

fn generate_differential_vectors(path: &str) -> Result<usize, String> {
    let mut forest = MemForest::new();
    let mut stump = Stump::new();
    let mut live: Vec<Option<BitcoinNodeHash>> = Vec::new();
    let mut sequence = 1_u64;
    let mut vectors = Vec::new();

    let initial: Vec<_> = (0..48)
        .map(|_| {
            let hash = generated_hash(sequence);
            sequence += 1;
            hash
        })
        .collect();
    record_transition(&mut forest, &mut stump, &[], &initial, &mut vectors)?;
    live.extend(initial.into_iter().map(Some));

    let mut random_state = 0xd1ff_e2e0_c0de_2026_u64;
    for round in 0..96 {
        let eligible: Vec<_> = live
            .iter()
            .enumerate()
            .filter_map(|(index, hash)| hash.map(|_| index))
            .collect();
        let max_deletions = eligible.len().min(6);
        let deletion_count = if round % 11 == 0 || max_deletions == 0 {
            0
        } else {
            1 + next_random(&mut random_state) as usize % max_deletions
        };
        let mut selected = Vec::new();
        while selected.len() < deletion_count {
            let index = eligible[next_random(&mut random_state) as usize % eligible.len()];
            if !selected.contains(&index) {
                selected.push(index);
            }
        }
        let deletions: Vec<_> = selected
            .iter()
            .map(|index| live[*index].expect("selected leaves are live"))
            .collect();
        let addition_count = 1 + next_random(&mut random_state) as usize % 5;
        let additions: Vec<_> = (0..addition_count)
            .map(|_| {
                let hash = generated_hash(sequence);
                sequence += 1;
                hash
            })
            .collect();

        record_transition(
            &mut forest,
            &mut stump,
            &deletions,
            &additions,
            &mut vectors,
        )?;
        for index in selected {
            live[index] = None;
        }
        live.extend(additions.into_iter().map(Some));
    }

    let encoded = serde_json::to_vec_pretty(&vectors).map_err(|error| error.to_string())?;
    fs::write(path, encoded).map_err(|error| error.to_string())?;
    Ok(vectors.len())
}

fn check_bridge_proof(path: &str) -> Result<usize, String> {
    let fixture = fs::read_to_string(path).map_err(|error| error.to_string())?;
    let fixture: BridgeFixture =
        serde_json::from_str(&fixture).map_err(|error| error.to_string())?;
    let block_bytes = hex::decode(&fixture.block).map_err(|error| error.to_string())?;
    let block: Block = consensus::deserialize(&block_bytes).map_err(|error| error.to_string())?;
    if block.block_hash().to_string() != fixture.response.blockhash {
        return Err("Core RPC block hash does not match the serialized block".to_owned());
    }

    let mut deletions = Vec::with_capacity(fixture.response.leaf_data.len());
    for response_leaf in fixture.response.leaf_data {
        let expected_header = (response_leaf.height << 1) | u32::from(response_leaf.coinbase);
        if response_leaf.header_code != expected_header {
            return Err("Core RPC leaf header code is inconsistent".to_owned());
        }
        let leaf = LeafData {
            block_hash: BlockHash::from_str(&response_leaf.blockhash)
                .map_err(|error| error.to_string())?,
            prevout: OutPoint {
                txid: Txid::from_str(&response_leaf.txid).map_err(|error| error.to_string())?,
                vout: response_leaf.vout,
            },
            header_code: response_leaf.header_code,
            utxo: TxOut {
                value: Amount::from_sat(response_leaf.amount),
                script_pubkey: ScriptBuf::from_bytes(
                    hex::decode(&response_leaf.script_pub_key)
                        .map_err(|error| error.to_string())?,
                ),
            },
        };
        let leaf_hash = leaf._get_leaf_hashes();
        if hex::encode(leaf_hash.to_byte_array()) != response_leaf.leaf_hash {
            return Err("Floresta leaf hash differs from the Core RPC leaf hash".to_owned());
        }
        deletions.push(leaf_hash);
    }

    let parent = Stump {
        leaves: fixture.response.parent_state.num_leaves,
        roots: parse_hashes(&fixture.response.parent_state.roots)?,
    };
    let proof = Proof::new(
        fixture.response.proof.targets,
        parse_hashes(&fixture.response.proof.hashes)?,
    );
    let updated = Consensus::update_acc(
        &parent,
        &block,
        fixture.response.height,
        proof,
        deletions,
    )
    .map_err(|error| error.to_string())?;
    if updated.leaves != fixture.response.state.num_leaves
        || hash_strings(&updated.roots) != fixture.response.state.roots
    {
        return Err("Floresta's updated Stump differs from the Core RPC state".to_owned());
    }
    Ok(1)
}

fn check_wire_proof(path: &str) -> Result<usize, String> {
    let fixture = fs::read_to_string(path).map_err(|error| error.to_string())?;
    let fixture: WireProofFixture =
        serde_json::from_str(&fixture).map_err(|error| error.to_string())?;
    let encoded = hex::decode(fixture.response_hex).map_err(|error| error.to_string())?;
    let proof: UtreexoProof =
        consensus::deserialize(&encoded).map_err(|error| error.to_string())?;
    if proof.block_hash.to_string() != fixture.block_hash {
        return Err("Floresta decoded a different uproof block hash".to_owned());
    }
    if proof.targets != fixture.targets {
        return Err("Floresta decoded different uproof targets".to_owned());
    }
    if hash_strings(&proof.proof_hashes) != fixture.proof_hashes {
        return Err("Floresta decoded different uproof hashes".to_owned());
    }
    if proof.leaf_data.len() != fixture.leaf_count {
        return Err("Floresta decoded a different compact leaf count".to_owned());
    }
    Ok(1)
}

fn main() -> Result<(), String> {
    let arguments: Vec<_> = env::args().collect();
    if arguments.len() == 3 && arguments[1] == "--bridge-proof" {
        let proof_count = check_bridge_proof(&arguments[2])?;
        println!("Floresta compatibility: {proof_count} Core bridge proof passed");
        return Ok(());
    }
    if arguments.len() == 3 && arguments[1] == "--wire-proof" {
        let proof_count = check_wire_proof(&arguments[2])?;
        println!("Floresta compatibility: {proof_count} Core wire proof passed");
        return Ok(());
    }
    if arguments.len() != 5 {
        return Err(
            "usage: floresta_compat <utreexo_leaf.json> <utreexo_stump.json> <utreexo_checkpoints.json> <differential-output.json>\n       floresta_compat --bridge-proof <core-rpc-fixture.json>\n       floresta_compat --wire-proof <core-p2p-fixture.json>"
                .to_owned(),
        );
    }
    let fixture_path = &arguments[1];
    let fixture = fs::read_to_string(&fixture_path).map_err(|error| error.to_string())?;
    let values: Vec<Value> = serde_json::from_str(&fixture).map_err(|error| error.to_string())?;
    let metadata = values
        .first()
        .ok_or_else(|| "fixture must contain metadata".to_owned())?;
    if metadata["tag"] != "UtreexoV1" {
        return Err("fixture has an unexpected Utreexo tag".to_owned());
    }
    let parent_vectors: Vec<ParentVector> =
        serde_json::from_value(metadata["parent_hashes"].clone())
            .map_err(|error| error.to_string())?;
    let parent_count = parent_vectors.len();
    for test in parent_vectors {
        check_parent(test)?;
    }

    let vector_count = values.len().saturating_sub(1);
    for value in values.into_iter().skip(1) {
        let test: TestVector = serde_json::from_value(value).map_err(|error| error.to_string())?;
        check_vector(test)?;
    }

    let stump_count = check_stump_vectors(&arguments[2])?;
    let checkpoint_count = check_checkpoint_vectors(&arguments[3])?;
    let differential_count = generate_differential_vectors(&arguments[4])?;

    println!(
        "Floresta compatibility: {vector_count} leaf, {parent_count} parent, {stump_count} Stump, {checkpoint_count} checkpoint, and {differential_count} generated transition vectors passed"
    );
    Ok(())
}
