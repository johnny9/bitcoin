// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit-license.php.

// This helper is built from the pinned utreexod module so its production wire
// decoder, rather than a duplicate parser, consumes Core's live utreexotx bytes.
package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"slices"

	"github.com/utreexo/utreexo"
	"github.com/utreexo/utreexod/wire"
)

type expectedLeaf struct {
	Confirmed  bool   `json:"confirmed"`
	HeaderCode uint32 `json:"header_code"`
	Amount     uint64 `json:"amount"`
	Script     string `json:"script_pub_key"`
}

type fixture struct {
	ResponseHex string         `json:"response_hex"`
	TxID        string         `json:"txid"`
	Targets     []uint64       `json:"targets"`
	NumLeaves   uint64         `json:"num_leaves"`
	Positions   []uint64       `json:"proof_positions"`
	ProofHashes []string       `json:"proof_hashes"`
	Inputs      []expectedLeaf `json:"inputs"`
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}

func main() {
	if len(os.Args) != 2 {
		fail("usage: utreexod_wire_compat FIXTURE.json")
	}
	data, err := os.ReadFile(os.Args[1])
	if err != nil {
		fail("read fixture: %v", err)
	}
	var expected fixture
	if err := json.Unmarshal(data, &expected); err != nil {
		fail("decode fixture: %v", err)
	}
	payload, err := hex.DecodeString(expected.ResponseHex)
	if err != nil {
		fail("decode response hex: %v", err)
	}

	reader := bytes.NewReader(payload)
	var message wire.MsgUtreexoTx
	if err := message.BtcDecode(reader, wire.ProtocolVersion, wire.WitnessEncoding); err != nil {
		fail("utreexod rejected Core utreexotx: %v", err)
	}
	if reader.Len() != 0 {
		fail("utreexod left %d trailing response bytes", reader.Len())
	}
	if got := message.TxHash().String(); got != expected.TxID {
		fail("txid mismatch: got %s want %s", got, expected.TxID)
	}
	if !slices.Equal(message.AccProof.Targets, expected.Targets) {
		fail("proof targets differ: got %v want %v", message.AccProof.Targets, expected.Targets)
	}
	desiredTargets := slices.Clone(expected.Targets)
	positions := utreexo.GetMissingPositions(expected.NumLeaves, nil, desiredTargets)
	if !slices.Equal(positions, expected.Positions) {
		fail("proof positions differ: got %v want %v", positions, expected.Positions)
	}
	if len(positions) != len(message.AccProof.Proof) {
		fail("proof position/hash count differs: got %d positions and %d hashes",
			len(positions), len(message.AccProof.Proof))
	}
	if len(message.AccProof.Proof) != len(expected.ProofHashes) {
		fail("proof hash count differs: got %d want %d", len(message.AccProof.Proof), len(expected.ProofHashes))
	}
	for i, hash := range message.AccProof.Proof {
		if got := hex.EncodeToString(hash[:]); got != expected.ProofHashes[i] {
			fail("proof hash %d differs: got %s want %s", i, got, expected.ProofHashes[i])
		}
	}
	if len(message.LeafDatas) != len(expected.Inputs) {
		fail("leaf count differs: got %d want %d", len(message.LeafDatas), len(expected.Inputs))
	}
	for i, leaf := range message.LeafDatas {
		want := expected.Inputs[i]
		if leaf.IsUnconfirmed() == want.Confirmed {
			fail("input %d confirmation marker differs", i)
		}
		if !want.Confirmed {
			continue
		}
		headerCode := uint32(leaf.Height) << 1
		if leaf.IsCoinBase {
			headerCode |= 1
		}
		if headerCode != want.HeaderCode || uint64(leaf.Amount) != want.Amount ||
			hex.EncodeToString(leaf.PkScript) != want.Script {
			fail("compact leaf %d differs", i)
		}
	}

	fmt.Printf("utreexod decoded Core utreexotx %s (%d inputs, %d proof hashes)\n",
		expected.TxID, len(message.LeafDatas), len(message.AccProof.Proof))
}
