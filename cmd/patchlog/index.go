package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/middle-management/patchlog/internal/client"
	"github.com/middle-management/patchlog/internal/derived"
	"github.com/middle-management/patchlog/internal/edge"
	"github.com/middle-management/patchlog/internal/follow"
	"github.com/middle-management/patchlog/internal/index"
	"github.com/middle-management/patchlog/internal/seal"
)

// indexCmd runs the indexing service of Addendum A:
//
//	patchlog index --ns matches,docs [--api http://localhost:8080] [--db index.db] [--addr :8081] …
//
// Results at /{ns}/at/{ns_id}, or /{ns}/view/{view}/at/{ns_id} for a private
// namespace (§A.4), are immutable and tagged idx:{ns} and r:{ns}/{name} per
// hit; only the current checkpoint's results are kept.
// Read-your-writes: ?min={ns_id} or ?min={ns}:{ns_id}, repeatable, which
// always redirects (§A.5). Results are answered only at the canonical form
// of their query (§A.5); a multi-key sort is one parameter,
// sort=-/kickoff,/title. Cache purges go to the CDN at --purge-url
// (repeatable), and are logged if it is unset.
//
// Encrypted namespaces (Addendum E): sealed ones are read with keys from
// POST /ns/{ns}/keys with --bearer's grant; --enc-key is the service's
// X-Wing private key (base64url seed, or private JWK), which unwraps keys
// wrapped to the grant's enc and reads e2e namespaces whose keyring names
// its public key (logged at start). A keyring entry opens only once its
// sig verifies under the signing key of an admin --trusted-signer names
// for its namespace (§E.3.2).
// Results over them are served sealed; see /_status for skipped
// namespaces.
//
// Edge grants of its own (§A.4, §C.5): POST /edge-grants
// exchanges a caller's grants for cookies for /{ns}/view/{view} of each private
// namespace it follows that they name and /_refs/view/{view} of the caller's
// subject set, under which a verifying edge may cache those results for
// every reader of the subject set, and DELETE /edge-grants?prefix=…
// withdraws them. They are signed with the last --edge-grant-key
// [KID=]FILE, a key of the service's own that the origin never holds
// (rotated as the origin's: cookies under any given are accepted), or
// without one a random key of this process, named --edge-grant-kid
// (default index). No kid of the service's may be one of the origin's
// (--origin-edge-grant-kid). Each exchange draws from the exchangeRate
// bucket of each principal it names (--exchange-rate RATE,BURST, default
// 10,100), shared by the instances on one --db.
type indexCmd struct {
	API                string        `arg:"--api,env:PATCHLOG_API" default:"http://localhost:8080" placeholder:"URL" help:"base URL of the patch-log API"`
	Origin             string        `arg:"--origin" placeholder:"URL" help:"URL to reach the deployment's origin at, where --api is a mirror or CDN in front of it: a 410 purged from --api drops the namespace's rows only once the origin answers it too; meanwhile they are kept, and the disagreement logged, with the same grant (TOOLS §G.2). Default: --api is taken to be the origin, which is safe only when it is"`
	DB                 string        `arg:"--db" default:"index.db" placeholder:"PATH" help:"SQLite database path of the index"`
	Addr               string        `arg:"--addr" default:":8081" help:"listen address of the query API"`
	NS                 string        `arg:"--ns,required" placeholder:"NS,NS" help:"comma-separated namespaces to follow"`
	Bearer             string        `arg:"--bearer,env:PATCHLOG_BEARER" placeholder:"GRANT" help:"grant for reading the namespaces (Authorization: Bearer)"`
	BearerFile         string        `arg:"--bearer-file,env:PATCHLOG_BEARER_FILE" placeholder:"FILE" help:"file holding --bearer (exclusive with it)"`
	Author             string        `arg:"--author,env:PATCHLOG_AUTHOR" placeholder:"NAME" help:"X-Author for a --dev server"`
	Branches           bool          `arg:"--branches" help:"also follow branches, building a preview index per branch (§F.8)"`
	Rebuild            bool          `arg:"--rebuild" help:"drop the index and replay from the beginning (§A.6)"`
	UntypedListing     bool          `arg:"--untyped-listing" default:"true" help:"list untyped documents in plain listings (never in text/facet/sort queries); --untyped-listing=false to leave them out"`
	MaxValidationSteps int           `arg:"--max-validation-steps" placeholder:"N" help:"validationSteps (§6.6, §12.2): the steps each read check and each item filtered by a grant may take in its rules' schema tests; one that needs more fails, or the item is left out. By default the origin's, which GET /ns/{ns}/principal gives the index's grant in writer.limits (SERVICES §A.4); set, at least 1, it overrides that"`
	MinWait            time.Duration `arg:"--min-wait" default:"2s" placeholder:"DURATION" help:"how long ?min= waits for the index to catch up (§A.5)"`
	SSE                bool          `arg:"--sse" help:"follow by server-sent events instead of long-poll"`
	FetchConcurrency   int           `arg:"--fetch-concurrency" default:"8" placeholder:"N" help:"how many documents the index fetches at once while applying the log, across all namespaces"`
	encKeyArgs
	keyringArgs
	credTransportArgs
	FollowAudTransition bool `arg:"--follow-aud-transition,env:PATCHLOG_FOLLOW_AUD_TRANSITION" help:"accept a grant whose root block has no aud, as minted before v0.93, exactly while the deployment does (serve --accept-grants-without-aud-until), asking it (GET /ns/{ns}/principal) with each such grant, for every namespace an answer draws on, before any other answer: 401 where it refuses, never 403 or 410, 503 where it doesn't answer; the index exchanges no edge grant for one. Without it such a grant is 401 (spec §C.1 Grants from before aud: services follow the deployment's end, none of their own)"`
	purgeArgs
	edgeArgs
	EdgeGrantKey       []string `arg:"--edge-grant-key,separate" placeholder:"[KID=]FILE" help:"a file holding a key the index signs its own edge-grant cookies with (§A.4, §C.5), named KID (a plain FILE takes --edge-grant-kid): a key of its own that the origin never holds, so neither one of the origin's --edge-grant-key files nor the key derived from --edge-secret (at least 16 bytes); repeatable, to rotate keys as the origin's rotate: cookies under any are accepted, and the last given signs new ones. Without it, a random one per process, so cookies don't survive a restart or reach another instance"`
	EdgeGrantKid       string   `arg:"--edge-grant-kid" default:"index" placeholder:"KID" help:"the name (kid) of the index's edge-grant key given as a plain --edge-grant-key FILE, or of the random one, which its cookies carry and a verifying edge looks the key up by (§C.5.3). No kid of the index's may be one of the origin's (--origin-edge-grant-kid): each key vouches only for its own prefixes, the index's for /{ns}/view/{view} and /_refs/view/{view}"`
	OriginEdgeGrantKid []string `arg:"--origin-edge-grant-kid,separate" placeholder:"KID[,KID]" help:"the origin's edge-grant kids, which no kid of the index's may be (repeatable or comma-separated; default origin). Keep the list in step with the origin's key rotation"`
	ExchangeRate       string   `arg:"--exchange-rate" placeholder:"RATE,BURST" help:"exchangeRate (§6.6, §C.5): edge-grant exchanges each principal may make at the index's POST /edge-grants, e.g. 10,100 (the default); the buckets are shared by the instances on one --db (§A.4)"`
	corsArgs
	shutdownArgs
}

func (a *indexCmd) run(string) {
	nss := splitList(a.NS)
	if len(nss) == 0 {
		log.Fatal("index: --ns is required")
	}
	if a.FetchConcurrency < 1 {
		log.Fatal("index: --fetch-concurrency must be at least 1")
	}
	copts := a.credTransportArgs.Options()
	if a.Bearer != "" {
		copts = append(copts, client.WithBearer(a.Bearer))
	}
	if a.Author != "" {
		copts = append(copts, client.WithAuthor(a.Author))
	}
	recipient := recipientKey("index", a.EncKey, a.EncKeyFile)
	kopts, err := a.keyringArgs.options()
	if err != nil {
		log.Fatalf("index: %v", err)
	}
	copts = append(copts, kopts...)
	// Keep a connection for each fetch and each namespace's long-poll, so
	// they are reused from one page to the next.
	copts = append(copts, client.WithKeys(client.NewKeys(recipient)), client.WithIdleConns(a.FetchConcurrency+len(nss)))
	c, err := client.New(a.API, copts...)
	if err != nil {
		log.Fatal(err)
	}

	ctx, sigs := shutdownSignals("patchlog index")

	steps := 0 // the origin's (index.Options.ValidationSteps)
	if a.MaxValidationSteps != 0 {
		if steps, err = validationSteps(a.MaxValidationSteps); err != nil {
			log.Fatal(err)
		}
	}
	opt := index.Options{FollowAudTransition: a.FollowAudTransition, ValidationSteps: steps, Client: c, Origin: a.Origin, DB: a.DB, Namespaces: nss, Branches: a.Branches, Rebuild: a.Rebuild,
		UntypedListing: a.UntypedListing, MinWait: a.MinWait, Recipient: recipient, FetchConcurrency: a.FetchConcurrency}
	if a.SSE {
		opt.FollowOptions = append(opt.FollowOptions, followSSE())
	}
	purger := cdnPurger(a.PurgeURL)
	if purger != nil {
		opt.Purger = purger
	}
	opt.Edge = edgeVerifier(a.EdgeSecret, a.EdgeHeader, a.EdgePrefixHeader)
	if opt.EdgeGrants, err = indexEdgeGrantCookies(a.EdgeGrantKid, originKids(a.OriginEdgeGrantKid), a.EdgeGrantKey, opt.Edge, &a.corsArgs); err != nil {
		log.Fatal("index: ", err)
	}
	if len(a.EdgeGrantKey) > 0 {
		log.Printf("index: edge grants: minted under kid %s, accepted under %s", opt.EdgeGrants.Kid(), strings.Join(opt.EdgeGrants.Kids(), ", "))
	}
	if a.ExchangeRate != "" {
		r, err := parseRate(a.ExchangeRate)
		if err != nil {
			log.Fatalf("index: --exchange-rate: %v", err)
		}
		opt.ExchangeRate = index.Rate{Rate: r.Rate, Burst: r.Burst}
	}
	// The core may still be starting: retry reading its origin.
	var ix *index.Index
	for {
		ix, err = index.Open(ctx, opt)
		if err == nil {
			break
		}
		if ctx.Err() != nil {
			log.Fatal(err)
		}
		log.Printf("%v; retrying", err)
		time.Sleep(time.Second)
	}
	defer closePurger(purger) // after ix.Close: its last purges are sent
	defer ix.Close()
	if !ix.FTS() {
		log.Printf("index: FTS5 is not available; text search uses LIKE")
	}

	srv := &http.Server{Addr: a.Addr, Handler: a.corsArgs.wrap(ix.Handler()), ReadHeaderTimeout: 10 * time.Second}
	ls := a.shutdownArgs.server("patchlog index", srv, nil)
	ln, err := net.Listen("tcp", a.Addr)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("patchlog index: following %s at %s, serving on %s", strings.Join(nss, ","), a.API, ln.Addr())
	serveOn(ls, ln)
	// The followers keep the index current while requests drain; they
	// stop after the HTTP server, and the database closes (deferred) last.
	runCtx, stopRun := context.WithCancel(context.Background())
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		if err := ix.Run(runCtx); err != nil && !errors.Is(err, context.Canceled) {
			log.Printf("patchlog index: following stopped: %v", err)
		}
	}()
	select {
	case <-ctx.Done():
	case <-runDone:
	}
	forceOnSecond(sigs)
	ls.Shutdown()
	stopRun()
	<-runDone
}

func followSSE() follow.Option { return follow.WithSSE() }

// indexEdgeGrantCookies returns the index's own edge-grant cookies (§A.4,
// §C.5.3): under the --edge-grant-key flags, [KID=]FILE as the
// origin takes them (readEdgeGrantKeys), a plain FILE named kid, minting
// with the last and accepting all; without one, a random key named kid.
// No kid may be one of the origin's, originKids, and no key the one
// derived from the edge secret, which the origin may hold: each key
// vouches only for its own prefixes. They are SameSite=None when pages on
// other origins may call with credentials (--cors-credentials-origin),
// else Lax.
func indexEdgeGrantCookies(kid string, originKids, keyFlags []string, ev *edge.Verifier, c *corsArgs) (*edge.Cookies, error) {
	if kid == "" {
		return nil, errors.New("--edge-grant-kid: empty")
	}
	keys, err := readEdgeGrantKeys(kid, keyFlags, nil, false)
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		keys = []edgeGrantKey{{kid: kid}} // a random key (edge.NewCookies)
	}
	derived := ev.CookieKey()
	for _, k := range keys {
		if slices.Contains(originKids, k.kid) {
			return nil, fmt.Errorf("edge-grant kid %q is the origin's (--origin-edge-grant-kid): the index's key is its own, and vouches only for its own prefixes (§C.5.3)", k.kid)
		}
		if derived != nil && bytes.Equal(k.key, derived) {
			return nil, fmt.Errorf("--edge-grant-key %s: that is the key derived from --edge-secret, which the origin may hold; the index's key is one the origin never holds (§C.5.3)", k.file)
		}
	}
	return cookiesOf(keys, c)
}

// recipientKey parses the service's X-Wing private key from --enc-key or
// --enc-key-file (nil if neither is set) and logs its public JWK, which
// goes into the service grant's enc and e2e keyrings.
func recipientKey(svc, value, file string) *seal.PrivateKey {
	var (
		k   *seal.PrivateKey
		err error
	)
	switch {
	case value != "" && file != "":
		log.Fatalf("%s: --enc-key and --enc-key-file are exclusive", svc)
	case value != "":
		k, err = derived.ParseRecipientKey(value)
	case file != "":
		k, err = derived.LoadRecipientKey(file)
	default:
		return nil
	}
	if err != nil {
		log.Fatalf("%s: %v", svc, err)
	}
	jwk, _ := json.Marshal(seal.RecipientJWK(k.PublicKey()))
	log.Printf("%s: recipient key %s (enc of the service grant, keyring recipient)", svc, jwk)
	return k
}

// originKids flattens repeated and comma-separated --origin-edge-grant-kid
// values, dropping duplicates, edge.DefaultKid if there are none.
func originKids(vals []string) []string {
	var out []string
	for _, k := range splitList(vals...) {
		if !slices.Contains(out, k) {
			out = append(out, k)
		}
	}
	if len(out) > 0 {
		return out
	}
	return []string{edge.DefaultKid}
}
