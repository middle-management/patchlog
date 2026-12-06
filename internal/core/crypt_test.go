package core

import (
	"crypto/rand"
	"testing"

	"github.com/middle-management/patchlog/internal/ids"
)

func TestRowSeal(t *testing.T) {
	t.Parallel()
	dek := make([]byte, dekSize)
	rand.Read(dek)
	id := ids.Of([]byte("x"))
	row := sealRow(dek, revAAD(7, id), []byte(`[{"op":"add"}]`))
	if !isSealed(string(row)) || isSealed(`[{"op":"add"}]`) || isSealed(`"s"`) {
		t.Fatal("version byte doesn't tell rows apart")
	}
	if b, err := openRow(dek, revAAD(7, id), row); err != nil || string(b) != `[{"op":"add"}]` {
		t.Fatalf("open: %v", err)
	}
	for _, aad := range [][]byte{revAAD(8, id), docAAD("heads", 7, 1), docAAD("snapshots", 7, 1)} {
		if _, err := openRow(dek, aad, row); err == nil {
			t.Fatal("a row opened under another aad")
		}
	}
}

func flip(b []byte, i int) []byte {
	c := append([]byte{}, b...)
	c[i] ^= 1
	return c
}
