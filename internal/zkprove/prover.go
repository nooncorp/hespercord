// Package zkprove generates sealed sender ZK proofs by shelling out to snarkjs.
// The proof demonstrates guild membership without revealing which member is sending.
package zkprove

import (
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/anthropic/angelcord/internal/crypto"
	"github.com/anthropic/angelcord/internal/merkle"
	"github.com/anthropic/angelcord/internal/protocol"
)

// Default circuit artifact paths relative to the working directory.
var (
	DefaultWasmPath = filepath.Join("circuits", "build", "sealed_sender_js", "sealed_sender.wasm")
	DefaultZKeyPath = filepath.Join("circuits", "build", "sealed_sender_final.zkey")
)

// ProveTimeout is the maximum time allowed for snarkjs proof generation.
const ProveTimeout = 60 * time.Second

// IsAvailable checks whether snarkjs is in PATH and can be executed.
func IsAvailable() bool {
	_, err := exec.LookPath("snarkjs")
	return err == nil
}

// GenerateSealedSenderProof generates a Groth16 proof of guild membership
// using the sealed_sender circuit via snarkjs.
//
// The proof demonstrates that the caller knows an identitySecret whose
// Poseidon(identitySecret) commitment is a leaf of the guild's Merkle tree,
// without revealing which leaf.
func GenerateSealedSenderProof(
	identitySecret *big.Int,
	tree *merkle.PoseidonMerkleTree,
	guildID string,
	commitment *big.Int,
	epoch int,
	wasmPath string,
	zkeyPath string,
) (*protocol.SealedSenderProof, error) {
	if wasmPath == "" {
		wasmPath = DefaultWasmPath
	}
	if zkeyPath == "" {
		zkeyPath = DefaultZKeyPath
	}

	// Resolve to absolute paths to avoid cwd-relative brittleness.
	var err error
	wasmPath, err = filepath.Abs(wasmPath)
	if err != nil {
		return nil, fmt.Errorf("resolve wasm path: %w", err)
	}
	zkeyPath, err = filepath.Abs(zkeyPath)
	if err != nil {
		return nil, fmt.Errorf("resolve zkey path: %w", err)
	}

	// Generate depth-20 extended proof.
	mProof, err := merkle.ProveExtended(tree, guildID, commitment, epoch)
	if err != nil {
		return nil, fmt.Errorf("generate merkle proof: %w", err)
	}

	// Compute nullifier scope and nullifier.
	now := time.Now().Unix()
	timeBucket := crypto.TimeBucket(now, crypto.DefaultBucketDuration)
	nullifierScope, err := crypto.ComputeNullifierScope(guildID, timeBucket)
	if err != nil {
		return nil, fmt.Errorf("compute nullifier scope: %w", err)
	}
	nullifier, err := crypto.ComputeNullifier(identitySecret, nullifierScope)
	if err != nil {
		return nil, fmt.Errorf("compute nullifier: %w", err)
	}

	guildIdFE := merkle.BytesToFieldElement([]byte(guildID))

	// Build witness input.
	siblings := make([]string, merkle.CircuitDepth)
	pathIndices := make([]string, merkle.CircuitDepth)
	for i := 0; i < merkle.CircuitDepth; i++ {
		siblings[i] = mProof.Siblings[i].Text(10)
		if mProof.PathBits[i] {
			pathIndices[i] = "1"
		} else {
			pathIndices[i] = "0"
		}
	}

	input := map[string]interface{}{
		"identitySecret": identitySecret.Text(10),
		"siblings":       siblings,
		"pathIndices":    pathIndices,
		"root":           mProof.Root.Text(10),
		"guildId":        guildIdFE.Text(10),
		"nullifierScope": nullifierScope.Text(10),
	}

	// Create temp directory for snarkjs I/O.
	tmpDir, err := os.MkdirTemp("", "zkprove-*")
	if err != nil {
		return nil, fmt.Errorf("create temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	inputPath := filepath.Join(tmpDir, "input.json")
	proofPath := filepath.Join(tmpDir, "proof.json")
	publicPath := filepath.Join(tmpDir, "public.json")

	inputJSON, err := json.Marshal(input)
	if err != nil {
		return nil, fmt.Errorf("marshal input: %w", err)
	}
	if err := os.WriteFile(inputPath, inputJSON, 0600); err != nil {
		return nil, fmt.Errorf("write input: %w", err)
	}

	// Shell out to snarkjs with a timeout to prevent hangs.
	ctx, cancel := context.WithTimeout(context.Background(), ProveTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, "snarkjs", "groth16", "fullprove",
		inputPath, wasmPath, zkeyPath,
		proofPath, publicPath,
	)
	output, err := cmd.CombinedOutput()
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return nil, fmt.Errorf("snarkjs timed out after %s", ProveTimeout)
		}
		return nil, fmt.Errorf("snarkjs fullprove: %w\noutput: %s", err, output)
	}

	// Parse proof and public signals.
	proofJSON, err := os.ReadFile(proofPath)
	if err != nil {
		return nil, fmt.Errorf("read proof: %w", err)
	}
	publicJSON, err := os.ReadFile(publicPath)
	if err != nil {
		return nil, fmt.Errorf("read public: %w", err)
	}

	var publicSignals []string
	if err := json.Unmarshal(publicJSON, &publicSignals); err != nil {
		return nil, fmt.Errorf("parse public signals: %w", err)
	}

	return &protocol.SealedSenderProof{
		Proof:          json.RawMessage(proofJSON),
		PublicSignals:  publicSignals,
		Nullifier:      nullifier.Text(16),
		NullifierScope: nullifierScope.Text(16),
		GuildID:        guildID,
		Epoch:          epoch,
	}, nil
}
