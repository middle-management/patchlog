package main

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/middle-management/patchlog/internal/core"
)

// checkUpgradeCmd lists what this version won't read in a database,
// opening it for reading only: no migration runs and nothing is written.
// It exits 1 if it names anything, so a deployment checks before it
// upgrades: encrypted data an earlier draft wrote keeps serve from
// starting, and a document this version's parser refuses answers 500.
type checkUpgradeCmd struct {
	DB string `arg:"--db,env:PATCHLOG_DB" default:"patchlog.db" placeholder:"PATH|URL" help:"SQLite database path, or a Postgres URL, as serve takes it"`
}

func (a *checkUpgradeCmd) run(string) {
	rep, err := core.CheckUpgrade(context.Background(), core.Options{Path: a.DB})
	if err != nil {
		fmt.Fprintln(os.Stderr, "check-upgrade:", err)
		os.Exit(2)
	}
	if len(rep.Pending) > 0 {
		fmt.Printf("%d migrations this version would apply at its first start: %s\n", len(rep.Pending), strings.Join(rep.Pending, ", "))
	}
	section := func(title string, list []core.EarlierDraftData) {
		if len(list) == 0 {
			return
		}
		fmt.Println(title)
		for _, f := range list {
			for _, w := range f.What {
				fmt.Printf("  namespace %s: %s\n", f.Namespace, w)
			}
		}
	}
	section("Encrypted data an earlier draft wrote, which this version can't read (serve refuses to start; export it with the earlier version first, per the spec's Upgrading to v0.93):", rep.EarlierDraft)
	section("Documents this version's parser refuses:", rep.Documents)
	for _, n := range rep.NotChecked {
		fmt.Println("not checked:", n)
	}
	if rep.Unreadable() {
		os.Exit(1)
	}
	fmt.Println("this version reads everything the database holds")
}
