package main

import (
	"strings"
	"testing"
)

// v0.93 §C.1: grant mint takes the deployment's origin as --aud or the
// block's aud, refusing a block without either, and the two disagreeing.
func TestV093MintAud(t *testing.T) {
	root := map[string]any{"kid": "k"}
	if err := mintAud(root, ""); err == nil || !strings.Contains(err.Error(), "--aud") {
		t.Fatalf("no aud: %v", err)
	}
	if err := mintAud(root, "https://cms.example"); err != nil || root["aud"] != "https://cms.example" {
		t.Fatalf("--aud: %v %v", err, root)
	}
	if err := mintAud(root, "https://cms.example"); err != nil {
		t.Fatalf("the same in both: %v", err)
	}
	if err := mintAud(root, "https://other.example"); err == nil || !strings.Contains(err.Error(), "differ") {
		t.Fatalf("different: %v", err)
	}
	if err := mintAud(map[string]any{"aud": "https://cms.example"}, ""); err != nil {
		t.Fatalf("the block's: %v", err)
	}
}
