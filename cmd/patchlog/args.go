package main

// Flag groups several commands share, embedded in their argument structs
// (go-arg flattens embedded structs), and the value types of flags that
// take a size.

import (
	"fmt"
	"strings"
	"time"

	"github.com/middle-management/patchlog/internal/bundle"
	"github.com/middle-management/patchlog/internal/core"
)

// byteSize is a size flag such as "64 MiB" (core.ParseSize). As a pointer
// field, nil means the flag wasn't given.
type byteSize int

func (s *byteSize) UnmarshalText(b []byte) error {
	n, err := core.ParseSize(string(b))
	if err != nil {
		return err
	}
	*s = byteSize(n)
	return nil
}

func (s byteSize) String() string { return fmt.Sprint(int(s)) }

// sizeOr is *s, or def when the flag wasn't given.
func sizeOr(s *byteSize, def int) int {
	if s == nil {
		return def
	}
	return int(*s)
}

// splitList splits comma-separated values, repeated flags or not, dropping
// empty entries.
func splitList(vals ...string) []string {
	var out []string
	for _, v := range vals {
		for _, s := range strings.Split(v, ",") {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}

// shutdownArgs are the HTTP server flags of serve, index, streams and dav:
// --shutdown-* and --server-timing.
type shutdownArgs struct {
	ServerTiming    bool          `arg:"--server-timing,env:PATCHLOG_SERVER_TIMING" help:"add a Server-Timing header to responses: the time until the headers (total) and, from serve, in database transactions (db), schema validation (validate) and engine writes (write); for debugging, since it tells every client how a request's time was spent"`
	ShutdownTimeout time.Duration `arg:"--shutdown-timeout" default:"30s" placeholder:"DURATION" help:"on SIGTERM/SIGINT, how long in-flight requests are waited for before they are cancelled (long-polls and event streams end at once)"`
	ShutdownDelay   time.Duration `arg:"--shutdown-delay" default:"0s" placeholder:"DURATION" help:"on SIGTERM/SIGINT, how long to keep serving with /_health answering 503 before stopping, so load balancers take the instance out of rotation first"`
}

// corsArgs are the --cors-* flags every server takes.
type corsArgs struct {
	CORSOrigin            []string      `arg:"--cors-origin,separate,env:PATCHLOG_CORS_ORIGINS" placeholder:"ORIGIN" help:"origin browser pages may call from, e.g. https://app.example, or * for any (repeatable or comma-separated; unset: no CORS)"`
	CORSCredentialsOrigin []string      `arg:"--cors-credentials-origin,separate" placeholder:"ORIGIN" help:"origin whose pages may call with credentials (cookies), such as edge-grant cookies (§C.5): named in Access-Control-Allow-Origin with Access-Control-Allow-Credentials: true, even when --cors-origin is * (repeatable or comma-separated; never *)"`
	CORSCredentials       bool          `arg:"--cors-credentials" help:"send Access-Control-Allow-Credentials, for pages that send cookies (needs explicit --cors-origin values; grants travel in Authorization and don't need it)"`
	CORSMaxAge            time.Duration `arg:"--cors-max-age" default:"10m" placeholder:"DURATION" help:"how long browsers may cache a CORS preflight"`
}

// purgeArgs is --purge-url, of serve, index and tree.
type purgeArgs struct {
	PurgeURL []string `arg:"--purge-url,separate" placeholder:"URL" help:"CDN URL that cache-tag purges are sent to, as PURGE with X-Purge-Tags (repeatable; e.g. http://cdn:8080/ for deploy/varnish). Unset: purges are only logged"`
}

// edgeArgs are the verifying-edge flags of serve, index and tree (§9).
type edgeArgs struct {
	EdgeSecret       string `arg:"--edge-secret" placeholder:"FILE" help:"file holding the secret a grant-verifying edge sends in --edge-header, with the prefix of the edge grant it checked in --edge-prefix-header (§9), each as one header line without a comma (so the secret has none): private reads it verified, with no Authorization, get edge lifetimes; every other private response is CDN-Cache-Control: no-store, and is served all the same. Unset: no verifying edge, and private responses are CDN-Cache-Control: no-store"`
	EdgeHeader       string `arg:"--edge-header" default:"X-Edge-Verified" placeholder:"NAME" help:"request header carrying --edge-secret"`
	EdgePrefixHeader string `arg:"--edge-prefix-header" default:"X-Edge-Prefix" placeholder:"NAME" help:"request header carrying the prefix of the edge grant the edge verified (§9)"`
}

// encKeyArgs name the X-Wing private key of the index and tree services.
type encKeyArgs struct {
	EncKey     string `arg:"--enc-key" placeholder:"B64URL" help:"the service's X-Wing private key (its 32-byte seed in base64url, or its private JWK as patchlog bundle keygen writes it), for sealed and e2e namespaces (Addendum E, §12.10)"`
	EncKeyFile string `arg:"--enc-key-file" placeholder:"PATH" help:"file holding --enc-key"`
}

// keyringArgs name the signing keys of the keyring admins a tool or
// service trusts to distribute e2e keys (§E.3.2); and the encryption
// levels it expects of namespaces (§7.1).
type keyringArgs struct {
	TrustedSigner []string `arg:"--trusted-signer,separate" placeholder:"[NS=]PUB.JWK" help:"file with the public signing key of a keyring admin trusted to distribute keys for namespace NS at this deployment, or for every namespace of it without NS= (an Ed25519 or ML-DSA-65 JWK, as patchlog bundle keygen --alg prints it): this tool opens and seals (reads, writes, prunes, re-encrypted merges, derived views) only under keys whose e2e keyring entry is signed by one of these or by its own --admin-key (§E.3.2); repeatable"`
	ExpectLevel   []string `arg:"--expect-level,separate" placeholder:"NS=LEVEL" help:"the encryption level namespace ns is known to have (at-rest, sealed or e2e). The tool holds it from its first request, so a server or cache that claims a lower one is refused, and with sealed or e2e a document served in the clear is too; a branch of ns is held at least at that level, so the tool reads a namespace's document once before trusting a first document in the clear from it (§7.1, Levels); without it a level is only held once learnt, in this process; repeatable"`
}

// credTransportArgs is --plain-http-origin, of every
// command that sends a grant: the tools (toolArgs), search, schema
// import, export, import and bundle verify, and the index, dav and streams
// services. It is defined with the bundle commands, which take it too.
type credTransportArgs = bundle.CredTransportArgs

// audGraceArgs is serve's --accept-grants-without-aud-until: the
// configured end of the transition for grants from before aud (§C.1),
// which the engine clamps (core.Options.AcceptGrantsWithoutAudUntil).
type audGraceArgs struct {
	AcceptGrantsWithoutAudUntil string `arg:"--accept-grants-without-aud-until,env:PATCHLOG_ACCEPT_GRANTS_WITHOUT_AUD_UNTIL" placeholder:"TIME" help:"the end, an RFC 3339 time, of a transition for grants minted before v0.93 (spec §C.1 Grants from before aud): until then a bearer grant whose root block has no aud is accepted, each logged, if its key was in force when this deployment upgraded (first ran v0.93 or later, recorded once) with a maxTtl and its exp is no later than the upgrade plus that maxTtl. The end is clamped to the upgrade plus the longest maxTtl of the keys then in force (logged at startup); a deployment that held no data from an earlier draft when it upgraded accepts none. A present aud that isn't this deployment's is refused throughout; the index follows with --follow-aud-transition"`
}

// deadline parses --accept-grants-without-aud-until: zero without it. One
// already past at now is logged as an error and ignored (zero).
func (a audGraceArgs) deadline(now time.Time, logf func(string, ...any)) (time.Time, error) {
	if a.AcceptGrantsWithoutAudUntil == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339, a.AcceptGrantsWithoutAudUntil)
	if err != nil {
		return time.Time{}, fmt.Errorf("--accept-grants-without-aud-until %q: not an RFC 3339 time, e.g. 2027-01-31T00:00:00Z", a.AcceptGrantsWithoutAudUntil)
	}
	if !now.Before(t) {
		logf("error: --accept-grants-without-aud-until %s is past: ignored, grants without aud are refused (§C.1)", t.UTC().Format(time.RFC3339))
		return time.Time{}, nil
	}
	return t, nil
}

// toolArgs are the connection flags of the client tools (merge, rebase,
// janitor, e2e).
type toolArgs struct {
	API         string `arg:"--api,env:PATCHLOG_API" default:"http://localhost:8080" placeholder:"URL" help:"deployment base URL"`
	Bearer      string `arg:"--bearer,env:PATCHLOG_BEARER" placeholder:"GRANT" help:"grant sent as Authorization: Bearer"`
	BearerFile  string `arg:"--bearer-file,env:PATCHLOG_BEARER_FILE" placeholder:"FILE" help:"file holding --bearer, so the grant is not in the process arguments or the shell history (exclusive with --bearer; a --bearer-file beats $PATCHLOG_BEARER, a --bearer beats $PATCHLOG_BEARER_FILE)"`
	Author      string `arg:"--author,env:PATCHLOG_AUTHOR" placeholder:"NAME" help:"X-Author (development servers only)"`
	JSON        bool   `arg:"--json" help:"print JSON"`
	SignKey     string `arg:"--sign-key,env:PATCHLOG_SIGN_KEY" placeholder:"[ALG:]KID:SEED" help:"[alg:]kid:seed (the seed 32 bytes in base64url, alg Ed25519, the default, or ML-DSA-65, §12.10): sign every step this tool writes with this key (§C.3.1). The kid must be listed in the signers of the grant (--bearer) the writes are sent under. Original signatures are never carried over"`
	SignKeyFile string `arg:"--sign-key-file,env:PATCHLOG_SIGN_KEY_FILE" placeholder:"FILE" help:"file holding --sign-key (exclusive with it, as --bearer-file is with --bearer)"`
	Dev         bool   `arg:"--dev" help:"ignored, kept for scripts: whether the deployment runs with authentication disabled is read from GET / (§1, §7)"`
	keyringArgs
	credTransportArgs
}

// identityArgs is --identity and --admin-key, of merge and rebase.
type identityArgs struct {
	Identity []string `arg:"--identity,separate" placeholder:"KEY.JWK" help:"file with an X-Wing private key (a private JWK {kty, alg, pub, priv} as patchlog bundle keygen writes it, or its base64url seed) for e2e namespaces (Addendum E.3): the key the keyrings (and --bearer's enc) name, to read the branch and re-encrypt for the target (§F.8); repeatable when they name different keys"`
	AdminKey string   `arg:"--admin-key,env:PATCHLOG_ADMIN_KEY" placeholder:"SIGNER.JWK" help:"e2e: file with a keyring admin's private signing key (Ed25519 or ML-DSA-65, as patchlog bundle keygen --alg writes it), which signs the entries of a successor's keyring (rebase, §F.8.1, §E.3.2), and is trusted to distribute keys"`
}
