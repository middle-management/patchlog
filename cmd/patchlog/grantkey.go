package main

import (
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/middle-management/patchlog/internal/grant"
	"github.com/middle-management/patchlog/internal/jsonv"
)

// mintArgs is --grant-key-file and --grant-block: a tool that holds a
// signing key mints its own grant for the run, so the grant never touches
// disk and the key isn't in the process arguments.
type mintArgs struct {
	GrantKeyFile string `arg:"--grant-key-file,env:PATCHLOG_GRANT_KEY_FILE" placeholder:"FILE" help:"file holding an Ed25519 private key: a private JWK (OKP, d), as patchlog bundle keygen --alg Ed25519 writes it, or a 32-byte seed in hex or base64url: mint a grant for this run with --grant-block, signed by it (exclusive with --bearer and --bearer-file)"`
	GrantBlock   string `arg:"--grant-block,env:PATCHLOG_GRANT_BLOCK" placeholder:"JSON" help:"root block of the grant to mint, as grant mint --block takes it; without exp it expires when the run's timeout does, and without aud it is for the deployment at --api, as its GET / names it"`
}

// bearer mints the grant mintArgs describe, expiring at the block's exp or
// else at deadline, and for the deployment the block's aud names or else
// the one origin gives, the canonical origin at the API's GET / (§C.1). It
// is "" when no key file is given. bearer is the grant the command has
// otherwise (--bearer, --bearer-file or their environment variables), which
// a key file excludes.
func (m mintArgs) bearer(bearer string, deadline time.Time, origin func() (string, error), warn io.Writer) (string, error) {
	if m.GrantKeyFile == "" {
		if m.GrantBlock != "" {
			return "", errors.New("--grant-block needs --grant-key-file")
		}
		return "", nil
	}
	if bearer != "" {
		return "", errors.New("--grant-key-file is exclusive with --bearer and --bearer-file (and $PATCHLOG_BEARER, $PATCHLOG_BEARER_FILE)")
	}
	if m.GrantBlock == "" {
		return "", errors.New("--grant-key-file needs --grant-block")
	}
	seed, err := readSecretFile("--grant-key-file", m.GrantKeyFile, warn)
	if err != nil {
		return "", err
	}
	key, err := grant.ParseSeed(seed)
	if err != nil {
		return "", fmt.Errorf("--grant-key-file: %w", err)
	}
	return mintGrant(key, m.GrantBlock, deadline, origin)
}

// mintGrant mints a grant with block, signed by key, adding an exp of
// deadline (whole seconds, UTC) where block has none, and an aud of
// origin's where it has none (§C.1).
func mintGrant(key []byte, block string, deadline time.Time, origin func() (string, error)) (string, error) {
	v, err := jsonv.Parse([]byte(block))
	root, ok := v.(map[string]any)
	if err != nil || !ok {
		return "", fmt.Errorf("--grant-block must be a JSON object: %v", err)
	}
	if _, ok := root["exp"]; !ok {
		root["exp"] = deadline.UTC().Truncate(time.Second).Format(time.RFC3339)
	}
	if _, ok := root["aud"]; !ok {
		if origin == nil {
			return "", errors.New("--grant-block has no aud, and there is no --api whose origin to take: give the deployment's canonical origin as aud (§C.1)")
		}
		o, err := origin()
		if err != nil {
			return "", fmt.Errorf("--grant-block has no aud, and the origin of --api: %w", err)
		}
		root["aud"] = o
	}
	g, err := grant.Mint(root, key)
	if err != nil {
		return "", fmt.Errorf("--grant-block: %w", err)
	}
	return g.Encode(), nil
}
