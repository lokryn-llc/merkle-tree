// Checks spec/vectors.json with Go's golang.org/x/mod/sumdb/{note,tlog}, an
// independent RFC 6962 / C2SP implementation: go run . ../vectors.json
package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strconv"

	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

func h(s string) (out tlog.Hash) { b, _ := hex.DecodeString(s); copy(out[:], b); return }
func hs(ss []string) (out tlog.RecordProof) {
	for _, s := range ss {
		out = append(out, h(s))
	}
	return
}

func main() {
	raw, _ := os.ReadFile(os.Args[1])
	var v struct {
		Signer      struct{ Vkey string }
		Checkpoints []struct {
			Size int64
			Note string
		}
		Records []struct {
			RecordHash string `json:"record_hash"`
		}
		Roots     map[string]string
		Inclusion []struct {
			Index    int64
			TreeSize int64 `json:"tree_size"`
			Path     []string
		}
		Consistency []struct {
			OldSize int64 `json:"old_size"`
			NewSize int64 `json:"new_size"`
			Path    []string
		}
	}
	json.Unmarshal(raw, &v)
	verifier, _ := note.NewVerifier(v.Signer.Vkey)
	for _, c := range v.Checkpoints {
		if _, err := note.Open([]byte(c.Note), note.VerifierList(verifier)); err != nil {
			panic(err)
		}
	}
	fmt.Println("checkpoints: all signatures verify with x/mod/sumdb/note")
	fail := false
	for _, p := range v.Inclusion {
		root := h(v.Roots[strconv.FormatInt(p.TreeSize, 10)])
		err := tlog.CheckRecord(hs(p.Path), p.TreeSize, root, p.Index, h(v.Records[p.Index].RecordHash))
		fmt.Println("inclusion", p.Index, p.TreeSize, err == nil)
		fail = fail || err != nil
	}
	for _, p := range v.Consistency {
		if p.OldSize == p.NewSize {
			continue
		}
		err := tlog.CheckTree(tlog.TreeProof(hs(p.Path)), p.NewSize, h(v.Roots[strconv.FormatInt(p.NewSize, 10)]), p.OldSize, h(v.Roots[strconv.FormatInt(p.OldSize, 10)]))
		fmt.Println("consistency", p.OldSize, p.NewSize, err == nil)
		fail = fail || err != nil
	}
	if fail {
		os.Exit(1)
	}
}
