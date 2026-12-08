//go:build ignore

// Writes mldsa-checkpoint-vectors.json with the CLL Go reference signer, and,
// given -witness URL, submits each pair to a running witness and verifies its
// receipts with the CLL Go ReceiptVerifier.
//
// Run from the go/ directory of a checkpointed-local-log checkout (Go 1.27):
//
//	cp <this file> ./gen.go && sed -i '' '/^\/\/go:build ignore$/d' gen.go
//	go run gen.go -out <path>/mldsa-checkpoint-vectors.json [-witness http://127.0.0.1:8000]
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/action-state-group/checkpointed-local-log/go/mmr"
	"github.com/action-state-group/checkpointed-local-log/go/witness"
)

type vector struct {
	Alg       int64  `json:"alg"`
	LogID     string `json:"log_id"`
	Seed      string `json:"seed_hex"`
	PublicKey string `json:"public_key_hex"`
	Kid       string `json:"kid_hex"`
	First     string `json:"first_hex"`
	FollowOn  string `json:"follow_on_hex"`
	// Signed by the same key over a different history of the same sizes.
	Fork string `json:"fork_hex"`
}

func must[T any](v T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return v
}

// pair signs a 3-leaf checkpoint and the 7-leaf one that extends it.
func pair(signer *checkpoint.MLDSASigner, logID string, salt int) (first, next []byte) {
	tree := must(mmr.New(nil))
	appendLeaves := func(from, to int) {
		for i := from; i <= to; i++ {
			must(tree.AppendHexIdentity(fmt.Sprintf("%064x", salt+i)))
		}
	}
	at := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	appendLeaves(1, 3)
	oldSize, oldRoot := tree.Size(), must(tree.Root())
	oldPeaks := must(tree.PeakHashesAt(oldSize))
	payload := must((checkpoint.Payload{LogID: logID, KeyID: signer.KeyID(), MMRSize: oldSize,
		Root: hex.EncodeToString(oldRoot), Timestamp: at}).CanonicalJSON())
	first = must(signer.SignCheckpoint(context.Background(), payload, oldPeaks, nil, nil))
	appendLeaves(4, 7)
	root := must(tree.Root())
	proof := must(tree.ConsistencyProof(oldSize, tree.Size()))
	payload = must((checkpoint.Payload{LogID: logID, KeyID: signer.KeyID(), MMRSize: tree.Size(),
		Root: hex.EncodeToString(root), PrevSize: oldSize, PrevRoot: hex.EncodeToString(oldRoot),
		Timestamp: at.Add(time.Minute)}).CanonicalJSON())
	next = must(signer.SignCheckpoint(context.Background(), payload, must(tree.PeakHashesAt(tree.Size())), oldPeaks, &proof))
	return first, next
}

func submit(url string, v vector, statement []byte, signer *checkpoint.MLDSASigner, authority ed25519.PublicKey, wantGrade string) {
	pub := must(hex.DecodeString(v.PublicKey))
	req := must(http.NewRequest("POST", url+"/checkpoints", bytes.NewReader(statement)))
	req.Header.Set("Checkpoint-Key", base64.RawURLEncoding.EncodeToString(pub))
	res := must(http.DefaultClient.Do(req))
	defer res.Body.Close()
	body := must(io.ReadAll(res.Body))
	if res.StatusCode != 200 {
		log.Fatalf("alg %d: HTTP %d %s", v.Alg, res.StatusCode, body)
	}
	var out struct {
		Receipt   string `json:"receipt_b64"`
		EntryHash string `json:"entry_hash"`
		Scheme    string `json:"entry_hash_scheme"`
		Leaf      int64  `json:"leaf_index"`
		Size      int64  `json:"tree_size"`
		Grade     string `json:"continuity_grade"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		log.Fatal(err)
	}
	verifier := must(witness.NewReceiptVerifier(authority)).WithTrustedSigners(must(signer.TrustedSigner(v.LogID)))
	err := verifier.Verify(statement, witness.Receipt{Bytes: must(base64.StdEncoding.DecodeString(out.Receipt)),
		EntryHash: out.EntryHash, EntryHashScheme: out.Scheme, LeafIndex: out.Leaf, TreeSize: out.Size})
	if err != nil || out.Grade != wantGrade {
		log.Fatalf("alg %d: verify=%v grade=%q want %q", v.Alg, err, out.Grade, wantGrade)
	}
	fmt.Printf("alg %d: receipt verified, grade %s\n", v.Alg, out.Grade)
}

func main() {
	out := flag.String("out", "", "vectors file to write")
	url := flag.String("witness", "", "witness base URL to submit to")
	flag.Parse()
	var vectors []vector
	seed := bytes.Repeat([]byte{7}, mldsa.PrivateKeySize)
	for _, params := range []mldsa.Parameters{mldsa.MLDSA65(), mldsa.MLDSA87()} {
		key := must(mldsa.NewPrivateKey(params, seed))
		signer := must(checkpoint.NewMLDSASigner(key, checkpoint.ProfileDefault))
		logID := fmt.Sprintf("mldsa-vector-%d", -signer.Algorithm())
		first, next := pair(signer, logID, 0)
		_, fork := pair(signer, logID, 1000)
		v := vector{Alg: signer.Algorithm(), LogID: logID, Seed: hex.EncodeToString(seed),
			PublicKey: hex.EncodeToString(key.PublicKey().Bytes()), Kid: signer.KeyID(),
			First: hex.EncodeToString(first), FollowOn: hex.EncodeToString(next), Fork: hex.EncodeToString(fork)}
		vectors = append(vectors, v)
		if *url != "" {
			res := must(http.Get(*url + "/anchor/authority-pubkey"))
			var a struct {
				Hex string `json:"pubkey_hex"`
			}
			if err := json.NewDecoder(res.Body).Decode(&a); err != nil {
				log.Fatal(err)
			}
			res.Body.Close()
			authority := ed25519.PublicKey(must(hex.DecodeString(a.Hex)))
			submit(*url, v, first, signer, authority, "first-seen")
			submit(*url, v, next, signer, authority, "continuity-witnessed")
		}
	}
	if *out != "" {
		data := must(json.MarshalIndent(vectors, "", "  "))
		if err := os.WriteFile(*out, append(data, '\n'), 0o644); err != nil {
			log.Fatal(err)
		}
	}
}
