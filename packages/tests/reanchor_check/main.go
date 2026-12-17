// SPDX-License-Identifier: Apache-2.0

// Command reanchor_check verifies a re-anchor chain with the AAC Go checker
// (agent-action-capsule go/reanchor). It reads one JSON object on stdin:
// {capsule, capsule_receipt_hex, statement, statement_receipt_hex, trusted_hex: [..]}
// and prints {ok, hops, findings}. packages/tests/test_receipt_reanchor.py builds a module
// around it that points at a local agent-action-capsule checkout.
package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"

	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	"github.com/action-state-group/agent-action-capsule/go/reanchor"
)

type input struct {
	Capsule             string   `json:"capsule"`
	CapsuleReceiptHex   string   `json:"capsule_receipt_hex"`
	Statement           string   `json:"statement"`
	StatementReceiptHex string   `json:"statement_receipt_hex"`
	TrustedHex          []string `json:"trusted_hex"`
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}

func main() {
	var in input
	must(json.NewDecoder(os.Stdin).Decode(&in))
	capsuleReceipt, err := hex.DecodeString(in.CapsuleReceiptHex)
	must(err)
	statementReceipt, err := hex.DecodeString(in.StatementReceiptHex)
	must(err)
	var trusted []cosekey.Key
	for _, encoded := range in.TrustedHex {
		raw, err := hex.DecodeString(encoded)
		must(err)
		key, err := cosekey.Parse(raw)
		must(err)
		trusted = append(trusted, key)
	}
	result := reanchor.Verify(reanchor.Chain{
		Capsule:        []byte(in.Capsule),
		CapsuleReceipt: capsuleReceipt,
		Statements:     []reanchor.Statement{{JSON: []byte(in.Statement), Receipt: statementReceipt}},
		Trusted:        trusted,
	})
	findings := []map[string]interface{}{}
	for _, f := range result.Findings {
		findings = append(findings, map[string]interface{}{"code": f.Code, "hop": f.Hop, "detail": f.Detail})
	}
	hops := []map[string]interface{}{}
	for _, h := range result.Hops {
		hops = append(hops, map[string]interface{}{"kind": h.Kind, "digest": h.Digest, "alg": h.Alg})
	}
	must(json.NewEncoder(os.Stdout).Encode(map[string]interface{}{"ok": result.OK, "hops": hops, "findings": findings}))
}
