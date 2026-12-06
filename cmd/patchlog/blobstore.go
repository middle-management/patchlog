package main

import (
	"context"
	"fmt"

	"github.com/middle-management/patchlog/internal/blobstores"
	"github.com/middle-management/patchlog/internal/core"
)

// blobArgs are --blob-store and its shorthand --blob-dir (§7.8: where blob
// bytes are stored), for serve and archive restore.
type blobArgs struct {
	BlobStore string `arg:"--blob-store,env:PATCHLOG_BLOB_STORE" placeholder:"URL" help:"where blob bytes are stored: file:///<directory>, or s3://<bucket>/<prefix>?region=…[&endpoint=…][&path-style=true] (credentials from the AWS environment variables, ~/.aws, or a web identity, container or instance role). Instances sharing a database must share it"`
	BlobDir   string `arg:"--blob-dir,env:PATCHLOG_BLOB_DIR" placeholder:"DIR" help:"directory blob bytes are stored in, short for --blob-store file:///<DIR>. With neither: <db>.blobs next to a SQLite file, else the database itself"`
}

// apply sets the engine's blob store, opt.Path being set
// (blobstores.ForDB).
func (a blobArgs) apply(opt *core.Options) error {
	if a.BlobStore != "" && a.BlobDir != "" {
		return fmt.Errorf("give --blob-store or --blob-dir ($PATCHLOG_BLOB_STORE or $PATCHLOG_BLOB_DIR), not both")
	}
	s, err := blobstores.ForDB(context.Background(), a.BlobStore, a.BlobDir, opt.Path)
	if err != nil {
		return fmt.Errorf("--blob-store/--blob-dir: %w", err)
	}
	opt.BlobStore = s
	return nil
}
