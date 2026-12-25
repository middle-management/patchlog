// Package core implements the patch log: identity, the write gate of §6.2,
// namespaces, batches, branches, deletion, pruning and the reads the HTTP
// API serves. It stores everything in SQLite with the layout of Addendum D.2,
// or in Postgres with the equivalent of Addendum D.8 (dialect.go).
//
// Resource writes and batches follow D.3: steps 1–6 of the gate run in a
// read transaction, outside the write lock; then one BEGIN IMMEDIATE
// transaction, serialised by an in-process mutex as well, re-checks that
// everything the decision depended on is unchanged and inserts (write.go
// writeOptimistic). That keeps invariant 6 exact: the configuration, heads
// and revocations a write is checked against are the ones it is inserted
// against. The rarer writes (config, branches, purges, prunes) still run
// their whole gate inside the write transaction; see docs/DESIGN.md.
//
// On Postgres several instances may share the database: advisory locks
// per namespace replace the mutex (pglock.go), held shared by the writers
// of a namespace's resources, which check inside them and serialise only
// to append to the namespace chain, and under contention commit in groups
// (groupcommit.go); and a tailer tells each instance of every commit, for
// its live readers and caches (tailer.go).
package core

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/middle-management/patchlog/internal/grant"
	"github.com/middle-management/patchlog/internal/ids"
	"github.com/middle-management/patchlog/internal/jsonv"
	"github.com/middle-management/patchlog/internal/lru"
	"github.com/middle-management/patchlog/internal/rules"
	"github.com/middle-management/patchlog/internal/schema"
	"github.com/middle-management/patchlog/internal/servertiming"
	"github.com/middle-management/patchlog/internal/sig"
)

// Options configure an Engine.
type Options struct {
	// Path of the SQLite database, or ":memory:", or a Postgres URL
	// (postgres://…, Addendum D.8).
	Path string
	// Origin is the deployment's canonical origin (§G.1), e.g. https://cms.example:
	// scheme://host[:port] in lowercase ASCII without a default port
	// (sig.CanonicalOrigin); Open refuses any other non-empty value. Every
	// grant presented names it in its root block's aud (§C.1), so with
	// authentication on Open refuses an empty one too.
	Origin string
	// AuthDisabled accepts every request (development only). The author is
	// taken from X-Author.
	AuthDisabled bool
	// AcceptGrantsWithoutAudUntil is the configured end of the transition
	// for grants from before aud (§C.1, v0.94; serve
	// --accept-grants-without-aud-until), zero for none: a deployment
	// that held data from an earlier draft when it first ran v0.93 or
	// later (the upgrade time, recorded once by a migration) accepts a
	// root block without aud, each logged, until this end clamped to the
	// upgrade time plus the longest maxTtl of the namespace keys then in
	// force; only one whose key was then in force with a maxTtl, its exp
	// no later than the upgrade time plus that maxTtl (audtransition.go).
	// A present aud not the deployment's is 401 throughout.
	AcceptGrantsWithoutAudUntil time.Time
	// OperatorKeys may create namespaces (§C.4 bootstrapping). They act as
	// keys with can ["*"] for namespace creation only.
	OperatorKeys []grant.Key
	// OperatorKeyHistory is the operator key history published as a JWK
	// Set (§C.4, operatorkeys.go): every operator key the deployment has
	// had, retired ones included, with the period it was in force. Keys of
	// OperatorKeys it doesn't list are published as in force since the
	// deployment's first namespace entry.
	OperatorKeyHistory []OperatorKeyPeriod
	// JWKSURI is the jwks_uri GET / publishes (§7, §C.4); default
	// <Origin>/.well-known/patchlog-keys, which the server serves.
	JWKSURI string
	// Limits are the namespace defaults of §6.6.
	Limits Limits
	// Maximums are the deployment maximums; a namespace can set its limits
	// up to them (and allowances too). Zero means equal to Limits, or
	// DefaultMaximums when Limits is zero too.
	Maximums Limits
	// GrantCacheEntries bounds the verified bearer grants kept by token
	// (default 65,536; auth.go), DocCacheBytes the documents kept by
	// revision id (default 256 MiB), and ReadCacheBytes the answers the
	// read cache keeps (default 64 MiB; readcache.go). All three evict
	// gradually, the first two the least recently used.
	GrantCacheEntries int
	DocCacheBytes     int
	ReadCacheBytes    int
	// LongPollInterval is the interval of §7.7 (default 20s).
	LongPollInterval time.Duration
	// Now overrides the clock (tests).
	Now func() time.Time
	// Purger receives cache-tag purges (§9). Nil logs them.
	Purger Purger
	// HeadSnapshotMax is the largest head document kept as a head snapshot
	// (D.4, default 16 KiB). Larger heads are folded from snapshots.
	HeadSnapshotMax int
	// SnapshotEveryRevisions and SnapshotEveryBytes decide when an
	// intermediate snapshot is written (D.4, defaults 100 and 64 KiB).
	SnapshotEveryRevisions int
	SnapshotEveryBytes     int
	// Archiver stores pruning archives (§8.6). Nil means no destination is
	// configured: pruning then needs a * key and writes no archive, and
	// retention rules can't name an archive.
	Archiver Archiver
	// RetentionInterval is how often the retention applier runs (§8.6).
	// Zero means one hour; negative disables it.
	RetentionInterval time.Duration
	// KeyStore wraps the data keys of encryption at rest (Addendum E.1).
	// Nil means none: a namespace document can't set encryption (422), and
	// content stored encrypted answers 500.
	KeyStore KeyStore
	// RotateEpochs, if positive, rotates every sealed namespace whose
	// current epoch is at least that old (§E.2.1), as RotateAuthor.
	RotateEpochs time.Duration
	// RotateOnRevoke rotates a sealed namespace's epoch (and its sealed
	// branches') right after a committed config write that adds a
	// revocation or removes or changes a key (§E.2.4).
	RotateOnRevoke bool
	// BeforeWriteLock is called by resource writes and batches after the
	// check phase (steps 1–6, outside the write lock) and before they take
	// the write lock and re-check (D.3). Tests use it to inject concurrent
	// writes deterministically; it may itself write through the engine.
	BeforeWriteLock func()
	// BeforeCommit is called by every write transaction, with its
	// context, after its work and right before it commits. Tests use it to
	// hold a write in flight (graceful shutdown); it must not write.
	BeforeCommit func(ctx context.Context)
	// LockedCheckBytes: on Postgres, a resource write or batch whose
	// patches are smaller than this, roughly as JSON, runs its check
	// inside its namespace's (shared) lock rather than first in a
	// transaction of its own (D.3), saving that transaction's and the
	// re-check's round trips. Zero means every write; negative, none.
	LockedCheckBytes int
	// GroupCommit: on Postgres, at most how many checked resource writes
	// and batches of one namespace one transaction appends and commits at
	// once (group commit, D.8; groupcommit.go). Zero means 32; 1 or less
	// turns group commit off, so every write commits on its own.
	GroupCommit int
	// FullValidation validates the whole document on every write. By
	// default a patch to a document this engine has validated against the
	// same schema revision is validated only where the patch can have
	// changed the verdict (validateStep); both give the same answer, and
	// this is there to rule the shortcut out when looking for a fault.
	FullValidation bool
	// MaxValidationSteps is the deployment's validationSteps (§6.6
	// Validation work, §12.2): it bounds the work of validating a write's
	// resulting document against its schema (§6.2 step 5) and of the
	// schema tests of the rules evaluated for that write, together. A step
	// is one schema or subschema applied to one value, and a write that
	// takes more is refused 422 with the limit validationSteps. Each read
	// check, exchange, key request and item filtered by a grant has such a
	// budget of its own for its rules' schema tests, and one that runs out
	// fails. Zero, or less, means DefaultMaxValidationSteps: no
	// deployment leaves it unbounded.
	MaxValidationSteps int
	// GroupCommitWait is at most how long a group waits for writes of its
	// namespace still in their check phase (zero means 200µs; negative,
	// no wait). Writes that find no group of their namespace never wait.
	GroupCommitWait time.Duration
	// LocalRateBuckets keeps the rate-limit buckets of §6.6 in this
	// instance's memory on Postgres too, as on SQLite, instead of in the
	// database (ratebuckets.go): only for a deployment of one instance,
	// since instances sharing a database must share their buckets (§6.6
	// Cost).
	LocalRateBuckets bool
	// BlobSweepInterval is how often pending blobs past blobGrace are
	// deleted (§7.8, SweepBlobs), and orphan blob files (SweepBlobFiles),
	// on the leader. Zero means ten minutes; negative disables it.
	BlobSweepInterval time.Duration
	// BlobStore is where blob bytes are stored (blobstore.go): a directory
	// (internal/fsblobs) or an object store such as S3 (internal/s3blobs);
	// internal/blobstores opens either from --blob-store or --blob-dir, and
	// picks the default (a directory next to a SQLite file). Nil keeps
	// the bytes in the database. Instances sharing a database must share
	// the store too.
	BlobStore BlobStore
	// BlobOrphanGrace is how old a file of the blob store must be before
	// the orphan sweep deletes it when no row names it (SweepBlobFiles).
	// Zero means an hour; it must exceed the longest transaction.
	BlobOrphanGrace time.Duration
	// TailInterval is how often the tailer polls the namespace logs on
	// Postgres (tailer.go, default 100 ms): it wakes live readers for
	// writes of other instances and invalidates in-memory caches.
	TailInterval time.Duration
	// RepurgeDelay is how long after a CDN tag purge (§8.3) it is sent
	// again, by a durable job on the leader (repurge.go, D.8): longer than
	// the read caches' staleness bound, the longest replica lag allowed and
	// the hard deadline of a response. Zero means three tail intervals plus
	// two minutes; negative disables the second purge.
	RepurgeDelay time.Duration
	// RepurgeInterval is how often the leader looks for second purges that
	// are due. Zero means ten seconds; negative disables the loop
	// (Repurge still sends them).
	RepurgeInterval time.Duration
	// RemovalInterval is how often the leader looks for purged namespaces
	// whose rows are left to remove (purgeremoval.go), beside at its start
	// and after its own purges. Zero means ten seconds; negative disables
	// the loop (RemovePurged still removes them).
	RemovalInterval time.Duration
	// FollowPurges follows the purges of trusted origins after imports
	// (§G.1, purgefollow.go).
	FollowPurges FollowPurgesOptions
	// StoreCompression is "zstd" to store the patch sets of namespaces
	// without encryption compressed (compress.go), or "" or "off" (the
	// default) to store canonical JSON. SQLite only: Open refuses it on
	// Postgres, which compresses large values itself (TOAST). Patch sets
	// are compressed in a write's check phase, outside the write lock;
	// heads and snapshots, and encrypted namespaces, are never compressed.
	//
	// Turning it on is a format change with no way back: versions without
	// it answer 500 for every resource with a compressed patch set (reads,
	// writes and retention alike), and turning it off again only stops
	// compressing new patch sets. The first Open with it on records that
	// in the database (a meta table); an Open with it off then logs that
	// the database may hold compressed patch sets, which it reads.
	StoreCompression string
	// StoreCompressMin is the smallest canonical patch set compressed, in
	// bytes (default 1024). A compressed one is kept only if it is at
	// least an eighth smaller. Negative compresses every patch set, even
	// if it doesn't shrink, for tests of the compressed form.
	StoreCompressMin int
	// NoFilteredReads turns off filtered namespace reads (§7.9, an
	// origin MAY): no namespace is covered, and partial readers get
	// §C.5's answers (403) as before v0.75. The zero value serves them.
	NoFilteredReads bool
	// SealBound is the message bound of every key the origin seals under
	// (§E.2.1): a request that would need a sealing past it is 503
	// (behind). Zero means 2³². SealRotateAt is the count at which a
	// key of the current epoch makes its namespace's rotation due (zero
	// means 2³¹), and SealBlock the counts an instance takes at once per
	// key (zero means 256; sealcount.go).
	SealBound    int64
	SealRotateAt int64
	SealBlock    int64
}

// Purger purges CDN cache tags.
type Purger interface{ PurgeTags(tags []string) }

type logPurger struct{}

func (logPurger) PurgeTags(tags []string) { log.Printf("cdn purge %v", tags) }

// Engine is the patch-log service.
type Engine struct {
	// seals are the sealing counts this instance took (sealcount.go).
	seals     sealCounter
	db        *sql.DB
	pg        bool // Postgres (Addendum D.8), not SQLite
	opt       Options
	mu        writerLock // serialises write transactions (SQLite)
	blobs     BlobStore  // nil: in the database
	validator *schema.Validator
	validated validatedDocs // revisions this engine found valid (validateStep)
	// How many typed documents step 5 validated in full, and by their
	// changes (ValidationCounts).
	validatedFull, validatedChange atomic.Int64

	hub  *hub
	rate *rateLimiter
	docs *docCache
	// schemaDocs are parsed schema revisions (schemaRevIn).
	schemaDocs *parsedCache
	ids        idCache
	deks       *dekCache
	comp       storeCodec // compressed patch sets (compress.go)
	ekeys      epochKeyCache
	// refsCache is the $refs of schema revisions by path (schemaRefsOf).
	refsMu    sync.Mutex
	refsCache lru.Cache[string, []string]
	// viewHeld is whether a view cookie's record held under every
	// document between its exchange's and a later one (viewHeldSince,
	// viewHeldKey).
	viewHeldMu sync.Mutex
	viewHeld   lru.Cache[[32]byte, bool]
	// judgedMem keeps recent per-revision read answers (judge), which
	// read_judged keeps for good.
	judgedMu  sync.Mutex
	judgedMem lru.Cache[judgedKey, bool]
	// served are the namespaces filtered_served holds, as this engine
	// has seen them (markServed).
	served      sync.Map
	schemaScans atomic.Int64
	cfgMu       sync.Mutex
	cfgCache    map[int64]*Config
	// trims counts the namespace purges this engine committed, whose rows
	// are then removed (purgeremoval.go): on SQLite a row's seq may be given again
	// once the rows above it are gone, so a cache keyed by seq or res is
	// flushed after such a commit, and a transaction that began before it
	// caches nothing more (tx.trimGen, cacheable).
	trims   atomic.Int64
	stmts   stmtCache
	rc      readCache
	bearers grantCache
	// audT is the transition for grants from before aud, nil without one
	// (Options.AcceptGrantsWithoutAudUntil, audtransition.go).
	audT atomic.Pointer[audTransition]
	// liveReads shares long-poll reads of a namespace log among their
	// waiters (live.go), and liveDone keeps their recent answers;
	// liveJoins counts the reads asked of them, and liveShared those made.
	liveReads  singleflight.Group
	liveDone   liveDone
	liveJoins  atomic.Int64
	liveShared atomic.Int64
	// quiet keeps what resource long-polls learned of quiet resources,
	// and liveQuiet counts the reads it answered (live.go).
	quiet     quietCache
	liveQuiet atomic.Int64
	stop      chan struct{}
	// removeDue wakes removalLoop after a namespace purge.
	removeDue chan struct{}
	// removalTurn is defaultRemovalTurn, or a test's.
	removalTurn time.Duration
	bg          sync.WaitGroup
	closeOnce   sync.Once
	// grantRoots are the root sub and kid of stored grants (grantref.go).
	grantRoots grantRootCache
	// retentionSkipped remembers retention rules already logged as
	// skipped for lack of an archive (§8.6), so each is logged once.
	retentionSkipped sync.Map
	// Postgres: when the tailer's last successful poll started (since
	// epoch, plus one; tailer.go), and the leader connection of the
	// background loops (pglock.go).
	epoch      time.Time
	lastPoll   atomic.Int64
	tailFrom   atomic.Uint64 // the tailer's position: every xid below it is read (SyncTail)
	leaderMu   sync.Mutex
	leaderConn *sql.Conn
	// afterWriteLock, if set, is called by resource writes and batches
	// once they hold the write lock, with the namespace (tests).
	afterWriteLock func(ns string)
	// onStatement, if set, is called with every statement a transaction
	// runs through tx's QueryRow, Query and Exec, as written, and its
	// arguments (tests that count statements). It is set right after Open,
	// with no background loop running.
	onStatement func(q string, args []any)
	// onReadTx, if set, is called as a read transaction begins: with its
	// rollback, two round trips on Postgres that onStatement doesn't see.
	onReadTx func()
	// purgeHoldersMax, if not 0, replaces the constant of that name for a
	// test: negative, every purge searches level by level (purgeLevels).
	purgeHoldersMax int
	// Group commit (groupcommit.go): the queues, the connections only
	// groups' transactions take (on Postgres), and for tests, noSolo
	// queues even a write that finds its namespace idle, groupStart is
	// called in a group's transaction once it holds its locks, and
	// groupMember before each of its writes' entries is appended.
	groups      groups
	commits     *commitPool
	noSolo      bool
	groupStart  func(t *tx, size int)
	groupMember func(t *tx, i int)
	// lone backs off readOne's reads without a transaction in namespaces
	// whose reads needed one (readone.go); noLone, for tests, makes
	// readOne always read in a transaction.
	lone   loneGate
	noLone bool
	// started is when the engine opened; firstEntry the created time of
	// the deployment's first namespace entry, once known (operatorkeys.go).
	started      time.Time
	firstEntryMu sync.Mutex
	firstEntry   time.Time
}

// testOptions, if set, adjusts the options of every engine opened (the
// package's own tests, compress_test.go).
var testOptions func(*Options)

// Open opens or creates the database.
func Open(opt Options) (*Engine, error) {
	if testOptions != nil {
		testOptions(&opt)
	}
	// GET / publishes the origin, and signing inputs, batch sources and
	// bundle headers carry it, all in the canonical form (§7, §3.5, §C.3,
	// §G.4.1): a deployment that started with another couldn't have its
	// bundles imported or its signatures verified elsewhere.
	if opt.Origin != "" && !sig.CanonicalOrigin(opt.Origin) {
		return nil, fmt.Errorf("core: origin %q is not a canonical origin (§C.3): scheme://host[:port] in lowercase ASCII, an IDN host as its A-label, without a default port, path or trailing slash", opt.Origin)
	}
	if opt.Origin == "" && !opt.AuthDisabled {
		return nil, errors.New("core: authentication needs the deployment's canonical origin (Options.Origin), which every grant names in aud (§C.1)")
	}
	if opt.Limits == (Limits{}) {
		opt.Limits = DefaultLimits()
		if opt.Maximums == (Limits{}) {
			opt.Maximums = DefaultMaximums()
		}
	}
	if opt.HeadSnapshotMax == 0 {
		opt.HeadSnapshotMax = 16 << 10
	}
	if opt.GrantCacheEntries <= 0 {
		opt.GrantCacheEntries = defaultGrantCacheEntries
	}
	if opt.DocCacheBytes <= 0 {
		opt.DocCacheBytes = defaultDocCacheBytes
	}
	if opt.ReadCacheBytes <= 0 {
		opt.ReadCacheBytes = defaultReadCacheBytes
	}
	if opt.SnapshotEveryRevisions == 0 {
		opt.SnapshotEveryRevisions = 100
	}
	if opt.SnapshotEveryBytes == 0 {
		opt.SnapshotEveryBytes = 64 << 10
	}
	if opt.Maximums == (Limits{}) {
		opt.Maximums = opt.Limits
	}
	// Options from before blobs (§7.8) leave their limits zero.
	defaultBlobLimits(&opt.Limits, DefaultLimits())
	defaultBlobLimits(&opt.Maximums, opt.Limits)
	// And from before exchangeRate (§6.6, §C.5), which only the deployment
	// sets: the Maximums' is the one in force.
	if opt.Limits.ExchangeRate == (Rate{}) {
		opt.Limits.ExchangeRate = DefaultLimits().ExchangeRate
	}
	if opt.Maximums.ExchangeRate == (Rate{}) {
		opt.Maximums.ExchangeRate = opt.Limits.ExchangeRate
	}
	// And from before logPageBytes (§6.6), deployment only too.
	if opt.Limits.LogPageBytes == 0 {
		opt.Limits.LogPageBytes = DefaultLimits().LogPageBytes
	}
	if opt.Maximums.LogPageBytes == 0 {
		opt.Maximums.LogPageBytes = opt.Limits.LogPageBytes
	}
	if opt.LongPollInterval == 0 {
		opt.LongPollInterval = 20 * time.Second
	}
	// Intervals are a positive whole number of milliseconds (§7.7, v0.88):
	// the phase is taken modulo the interval in milliseconds.
	if opt.LongPollInterval < time.Millisecond || opt.LongPollInterval%time.Millisecond != 0 {
		return nil, fmt.Errorf("core: the long-poll interval %v is not a positive whole number of milliseconds (§7.7)", opt.LongPollInterval)
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Purger == nil {
		opt.Purger = logPurger{}
	}
	if err := checkOperatorKeyHistory(&opt); err != nil {
		return nil, err
	}
	if opt.GroupCommit == 0 {
		opt.GroupCommit = defaultGroupCommit
	}
	if opt.MaxValidationSteps <= 0 {
		opt.MaxValidationSteps = DefaultMaxValidationSteps
	}
	if opt.GroupCommitWait == 0 {
		opt.GroupCommitWait = defaultGroupCommitWait
	}
	if err := checkStoreCompression(&opt); err != nil {
		return nil, err
	}
	// Before migrating: a database holding encrypted data an earlier
	// draft wrote, which this version can't read, is refused, unchanged
	// (earlierdraft.go).
	db, pg, err := openDB(opt.Path, func(db *sql.DB, pg bool) error {
		found, err := earlierDraftData(db, pg)
		if err != nil {
			return fmt.Errorf("checking for encrypted data an earlier draft wrote: %w", err)
		}
		if len(found) > 0 {
			return earlierDraftError(found)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	blobs := opt.BlobStore
	if blobs == nil && pg {
		log.Print("blob bytes are stored in the database: give --blob-store (an s3:// bucket, or a file:// directory every instance shares) to store them outside it")
	}
	if opt.RetentionInterval == 0 {
		opt.RetentionInterval = time.Hour
	}
	e := &Engine{
		db:         db,
		pg:         pg,
		opt:        opt,
		blobs:      blobs,
		validator:  schema.NewValidator(),
		hub:        newHub(),
		rate:       newRateLimiter(),
		docs:       newDocCache(opt.DocCacheBytes),
		schemaDocs: newParsedCache(4096),
		deks:       newDEKCache(4096),
		cfgCache:   map[int64]*Config{},
		stop:       make(chan struct{}),
		removeDue:  make(chan struct{}, 1), removalTurn: defaultRemovalTurn,
		started: opt.Now().UTC(),
	}
	e.refsCache.MaxEntries = 65536
	e.viewHeld.MaxEntries = 65536
	e.rc.maxBytes = opt.ReadCacheBytes
	e.bearers.lru.MaxEntries, e.bearers.lru.MaxBytes = opt.GrantCacheEntries, maxGrantCacheBytes
	if err := e.checkKeyStore(); err != nil {
		db.Close()
		return nil, err
	}
	if err := e.openStoreCodec(); err != nil {
		e.comp.close()
		db.Close()
		return nil, err
	}
	if err := e.markBlobSealings(); err != nil {
		e.comp.close()
		db.Close()
		return nil, fmt.Errorf("marking the database as opened by this version: %w", err)
	}
	if err := e.fillGrantRoots(context.Background()); err != nil {
		e.comp.close()
		db.Close()
		return nil, fmt.Errorf("storing the root sub and kid of grants stored without them: %w", err)
	}
	if pg && !opt.LocalRateBuckets {
		// The buckets of every instance on the database (ratebuckets.go).
		if e.rate.store, err = openBucketStore(opt.Path); err != nil {
			db.Close()
			return nil, err
		}
	}
	if e.grouping() {
		// The group commits' own connections (groupcommit.go).
		if e.commits, err = openCommitPool(opt.Path); err != nil {
			e.rate.close()
			db.Close()
			return nil, err
		}
	}
	if pg {
		if e.opt.TailInterval <= 0 {
			e.opt.TailInterval = 100 * time.Millisecond
		}
		s, err := e.tailStart(context.Background())
		if err != nil {
			e.rate.close()
			e.commits.close()
			db.Close()
			return nil, fmt.Errorf("starting the tailer: %w", err)
		}
		e.epoch = time.Now()
		e.rc.fresh, e.rc.headTTL = e.fresh, e.freshFor()
		e.bg.Add(1)
		go e.tailLoop(s)
	}
	if opt.RetentionInterval > 0 {
		e.bg.Add(1)
		go e.retentionLoop(opt.RetentionInterval)
	}
	if e.opt.BlobSweepInterval == 0 {
		e.opt.BlobSweepInterval = 10 * time.Minute
	}
	if e.opt.BlobSweepInterval > 0 {
		e.bg.Add(1)
		go e.blobSweepLoop(e.opt.BlobSweepInterval)
	}
	if opt.RotateEpochs > 0 {
		e.bg.Add(1)
		go e.rotateLoop(opt.RotateEpochs)
	}
	// Rotations due after a revocation (RotateOnRevoke records them) and
	// at the message bound (sealcount.go).
	e.bg.Add(1)
	go e.rotateRetryLoop()
	if e.opt.RepurgeDelay == 0 {
		e.opt.RepurgeDelay = 3*e.opt.TailInterval + 2*time.Minute
	}
	if e.opt.RepurgeInterval == 0 {
		e.opt.RepurgeInterval = 10 * time.Second
	}
	if e.opt.RepurgeDelay > 0 && e.opt.RepurgeInterval > 0 {
		e.bg.Add(1)
		go e.repurgeLoop(e.opt.RepurgeInterval)
	}
	if e.opt.RemovalInterval == 0 {
		e.opt.RemovalInterval = 10 * time.Second
	}
	if e.opt.RemovalInterval > 0 {
		e.bg.Add(1)
		go e.removalLoop(e.opt.RemovalInterval)
	}
	if e.opt.FollowPurges.Interval == 0 {
		e.opt.FollowPurges.Interval = 5 * time.Minute
	}
	if len(e.opt.FollowPurges.Origins) > 0 && e.opt.FollowPurges.Interval > 0 {
		e.bg.Add(1)
		go e.purgeFollowLoop(e.opt.FollowPurges.Interval)
	}
	if err := e.loadAudTransition(context.Background()); err != nil {
		e.Close()
		return nil, err
	}
	return e, nil
}

// Close stops the background loops and closes the database.
func (e *Engine) Close() error {
	e.closeOnce.Do(func() { close(e.stop) })
	e.bg.Wait()
	e.resign()
	e.stmts.close()
	if validateBoth {
		// The oracle of derived entries (entrybody.go), over every entry
		// the engine's database holds.
		if err := e.checkDerived(context.Background()); err != nil {
			panic(err)
		}
	}
	if testing.Testing() {
		// The oracle of the start-up check (earlierdraft.go): nothing
		// this version wrote is ever taken for an earlier draft's.
		if found, err := earlierDraftData(e.db, e.pg); err == nil && len(found) > 0 {
			panic(fmt.Sprintf("core: this version's data taken for an earlier draft's: %+v", found))
		}
	}
	err := e.db.Close()
	e.comp.close()
	e.rate.close()
	e.commits.close()
	return err
}

// Ping checks that the database is reachable (the /_ready check).
func (e *Engine) Ping(ctx context.Context) error { return e.db.PingContext(ctx) }

// SpecVersion is the version of the Patch Log specification this
// implementation follows, published at GET / as { "spec" } (§7, §7.4), in
// dotted decimal numbers compared component by component.
const SpecVersion = "0.95"

// AuthMode is what GET / publishes as "auth" (§1, §7): "grants" when
// requests authenticate with grants (Addendum C), "disabled" for a
// development deployment, where every request counts as holding a * key
// and the namespace entries it writes record "grant": null (§7.4).
func (e *Engine) AuthMode() string {
	if e.opt.AuthDisabled {
		return "disabled"
	}
	return "grants"
}

// Origin is the deployment origin.
func (e *Engine) Origin() string { return e.opt.Origin }

// LongPollInterval is the §7.7 interval.
func (e *Engine) LongPollInterval() time.Duration { return e.opt.LongPollInterval }

// Limits are the deployment maximums, which bound request bodies.
func (e *Engine) Limits() Limits { return e.opt.Maximums }

// parseConfig parses a namespace document with this deployment's limits.
func (e *Engine) parseConfig(doc any) (*Config, error) {
	return parseConfig(doc, e.opt.Limits, e.opt.Maximums)
}

// parseStoredConfig parses a stored namespace document, holding its limits
// and allowances to this deployment's maximums rather than refusing them:
// a value stored before a maximum was lowered (§6.6).
func (e *Engine) parseStoredConfig(doc any) (*Config, error) {
	return parseConfigIn(doc, e.opt.Limits, e.opt.Maximums, configMode{stored: true})
}

func (e *Engine) now() time.Time { return e.opt.Now().UTC() }

// Now is the engine's clock (Options.Now), for the server's edge grants.
func (e *Engine) Now() time.Time { return e.now() }

// Error is an API error: an HTTP status and the JSON body of §12.
type Error struct {
	Status int
	Body   map[string]any
	Header http.Header
	// Public, when set, carries a namespace's cache visibility with a
	// not_found or a namespace purge's 410: unknown ids are answered with
	// §9's short class and purges with its long one, which the server
	// derives from it. Write responses leave it unset (no-store).
	Public *bool
	// ranOut marks the 422 of a write whose step-1 rules ran out of
	// validationSteps while none of them failed outright (authorize): it
	// answers only after the step's other checks and the rate limits,
	// which draw on the caller's own buckets alone (§6.2 step 1, §6.6
	// Validation work; stepOneRanOut).
	ranOut bool
	// readRanOut marks the refusal of a read transaction during which the
	// request's one budget ran out (ranOutRefusal, ReadBudgetRanOut).
	readRanOut bool
}

func (e *Error) Error() string {
	return fmt.Sprintf("%d %v", e.Status, e.Body)
}

// Code is the body's code.
func (e *Error) Code() string { s, _ := e.Body["code"].(string); return s }

func apiErr(status int, code string, kv ...any) *Error {
	b := map[string]any{"code": code}
	for i := 0; i+1 < len(kv); i += 2 {
		b[kv[i].(string)] = kv[i+1]
	}
	return &Error{Status: status, Body: b}
}

func badInput(msg string) *Error  { return apiErr(400, "bad_input", "message", msg) }
func notFound() *Error            { return apiErr(404, "not_found") }
func gone(kv ...any) *Error       { return apiErr(410, "gone", kv...) }
func invalid(msg string) *Error   { return apiErr(422, "invalid", "message", msg) }
func forbidden(msg string) *Error { return apiErr(403, "forbidden", "message", msg) }

// limitErr refuses a size or a count over a limit of §6.6: limit names its
// key, measured what was found (a lower bound where reading stopped) and
// max the limit in force (§6.6, §12).
func limitErr(status int, key string, measured, max int64, msg string) *Error {
	return apiErr(status, "limit", "message", msg, "limit", key, "measured", measured, "max", max)
}

// limitKeyErr refuses a duration or a rate over a limit of §6.6, which
// carries no sizes: only limit, its key.
func limitKeyErr(status int, key, msg string) *Error {
	return apiErr(status, "limit", "message", msg, "limit", key)
}

// tx is one database transaction with the engine's helpers.
type tx struct {
	*sql.Tx
	ctx   context.Context
	e     *Engine
	now   time.Time
	write bool
	// unreadable: the transaction purges a namespace whose stored
	// document this version can't read (configErr, purgeUnreadable).
	unreadable bool
	notify     map[string]bool // namespaces whose logs changed
	// wake are, per namespace in notify, the resources its new entries
	// name (wakeFor), or nil when one of them concerns the whole
	// namespace: the live readers to wake after commit.
	wake map[string]map[string]bool
	tags []string // cache tags to purge after commit
	// lastNS is the seq of the last namespace entry this transaction
	// appended: what a CDN purge it sends is keyed on (repurge.go).
	lastNS    int64
	flushDocs bool
	// purgedNSs marks a write that purged a namespace (markPurged), whose
	// rows are then removed, and trimGen is Engine.trims as the transaction
	// began (cacheable).
	purgedNSs bool
	trimGen   int64
	// sharedAuthors and sharedGrants are the authors and grants the
	// namespaces this transaction purged referred to (releaseShared), and
	// removedShared marks a write that removed some of them, which no
	// namespace refers to any more (collectShared).
	sharedAuthors, sharedGrants []int64
	removedShared               bool
	// idGen is idCache.gen as the transaction began: a transaction older
	// than the last time the cached author ids were forgotten caches none
	// (learnAuthor).
	idGen int64
	// metaChanged marks a write that changes what reads may return beyond
	// a namespace's log: its configuration, or a purge (readcache.go).
	metaChanged bool
	docPuts     []docPut // documents to cache after commit
	// reqCreds are the request's grant and those of Source-Authorization,
	// for an in_use answer's referencing list (§6.1, the rule for other
	// namespaces of §7.5).
	reqCreds []Credentials
	// decoded are bearer grants this transaction already decoded and
	// hasn't verified (decodeGrant), so a request naming many namespaces
	// decodes each grant once (POST /edge-grants).
	decoded map[string]*grant.Grant
	// deps, when set, records what a write's check phase read that a
	// concurrent write could change (D.3 re-check).
	deps *writeDeps
	// schemas are the schema paths resolved in this transaction, per
	// writer (loadSchema).
	schemas map[schemaKey]schemaLoaded
	// meter, when set, is the validation meter of the write being
	// checked, which its rules' schema tests draw on (writeMeter); nil
	// for reads, which nothing bounds.
	meter *writeMeter
	// readMeter is the budget of validationSteps of the read checks made
	// while it is set (readScope), nil outside one: every read check then
	// gets a fresh budget.
	readMeter *writeMeter
	// stepOneAttrs is set while a resource write or batch is checked
	// (checkItems): an attrs check that runs out then is its step-1
	// run-out (chargeAttrs); anywhere else it refuses the grant.
	stepOneAttrs bool
	// judged are the per-revision read answers this transaction gave that
	// read_judged doesn't hold yet (judge, flushJudged).
	judged []judgedRow
	// viewServed is the namespace a view of which this transaction
	// admitted a read at (filteredAdmit), "" for none: recorded once it
	// has ended (markServed).
	viewServed string
	// rateDrawn, when set, records that a write drew its rate-limit tokens,
	// so a transaction run again (Postgres, pglock.go) doesn't draw them
	// twice.
	rateDrawn *bool
	// drawLater, when set (a write's check outside the lock on the store's
	// buckets, checkOutside), records the rate-limit draws instead of
	// making them (admit).
	drawLater *drawLater
	// solo marks a read run without a transaction (readOne), and
	// soloUsed that it has run its one statement, soloRows its rows.
	solo, soloUsed bool
	soloRows       *sql.Rows
	// memo and dirty: rows read in this transaction, and whether it has
	// written (memo.go).
	memo  memo
	dirty bool
	// links and kept: the chains of bases read in this transaction, as
	// what never changes of a namespace and as whole rows (chain.go).
	links   map[int64]nsLink
	kept    map[int64]nsRow
	ownRevs map[int64]revRow
	revIDs  map[int64]ids.ID
	// grants maps an author authenticated in this transaction under a
	// grant to that grant (actorID): the namespace entries written for it
	// record the grant's id (§5, §7.4, §C.3), unless serverWrites > 0,
	// while the transaction writes entries of its own, such as propagated
	// purges (§8.3), which record none. storedGrants are the grants stored
	// in it, whether encrypted and their numbers (storeGrant).
	grants       map[int64]*grant.Grant
	serverWrites int
	// unauth are the authors of requests made in this transaction while
	// authentication is disabled (actorID): the entries written for them
	// record "grant": null (ns_log.no_auth, §1, §7.4), unless serverWrites
	// > 0, so the server's own entries still record no grant at all.
	unauth       map[int64]bool
	storedGrants map[ids.ID]storedGrant
	// Encryption at rest (crypt.go): data keys created in this
	// transaction (cached once committed), whether a purge destroyed keys,
	// and resources' levels.
	newDEKs   map[int64][]byte
	flushDEKs bool
	resLevels map[int64]int
	// Sealed namespaces (sealed.go): epoch keys created in this
	// transaction, whether a namespace purge destroyed some, and the
	// namespaces whose config change revoked access (rotate-on-revoke).
	newEpochKeys   map[epochRef][]byte
	flushEpochKeys bool
	rotate         []string
	// Postgres: the advisory locks held (pglock.go), the largest key among
	// them, and whether reading namespaces locks them (noLock > 0: no).
	locks  map[int32]lockMode
	maxKey int32
	// logLocks are the log locks held (logClass, D.8), maxLogKey the
	// largest, and logPlan the ones a restarted transaction takes in
	// ascending order at its first append (errRelock).
	logLocks  map[int32]bool
	maxLogKey int32
	logPlan   map[int32]bool
	// logHeads, when set (a group commit's transaction, or a purge's on
	// Postgres, which reads them in one statement, purgeApply), are the
	// heads of the chains it appended to or read under their log locks,
	// which it knows while it holds those.
	logHeads map[int64]logHead
	// cancelDue, when set (a group commit's transaction), cancels its ctx
	// right before the commit if every request of the group is cancelled:
	// commitGroup learns of that through context.AfterFunc, whose
	// functions run in goroutines that may not have run yet.
	cancelDue func()
	noLock    int
	// oracle > 0 while a check of PATCHLOG_TEST_VALIDATE_BOTH runs
	// (asOracle): its statements aren't reported to onStatement.
	oracle int
	// sharedNS is the namespace a resource write or batch appends to
	// holding its lock only shared (pglock.go); 0 if none.
	sharedNS int64
	// exclusive makes a resource write or batch lock its namespace
	// exclusively, as other writes do (writeLocked's last attempt).
	exclusive bool
	// Blob files (blobstore.go): those this transaction stored, deleted
	// if it rolls back, and those whose rows it deleted, deleted once it
	// has committed.
	newFiles  []string
	dropFiles []string
}

// logHead is a namespace chain's head entry.
type logHead struct {
	seq int64
	id  ids.ID
}

type docPut struct {
	id  ids.ID
	doc []byte
}

// read runs f in a read transaction. One that serves the first view of a
// namespace this engine has seen served (viewServed) runs again once
// markServed has committed, so that the answer is read from a snapshot
// taken after the mark (markServed).
func (e *Engine) read(ctx context.Context, f func(t *tx) error) (err error) {
	defer func() { err = asUnavailable(err) }()
	budget, _ := ctx.Value(readBudgetKey{}).(*writeMeter)
	var spent rules.Meter
	var charged map[*actor]bool
	if budget != nil {
		spent, charged = budget.Meter, maps.Clone(budget.charged)
	}
	for {
		var judged []judgedRow
		var served string
		err = e.read1(ctx, func(t *tx) error {
			defer func() { judged, served = t.judged, t.viewServed }()
			// The read checks of a request share one budget (§6.6).
			defer t.requestScope(ctx)()
			over := budget != nil && budget.Over
			return ranOutRefusal(f(t), budget != nil && !over && budget.Over)
		})
		// Per-revision answers it gave are kept once it has ended (judge).
		e.flushJudged(ctx, judged)
		if err != nil || served == "" {
			return err
		}
		if _, ok := e.served.Load(served); ok {
			return nil
		}
		if err := e.markServed(ctx, served); err != nil {
			return err
		}
		// Read again, the request's budget as it was before: the answer
		// just read is from a snapshot taken before the mark.
		if budget != nil {
			budget.Meter, budget.charged = spent, maps.Clone(charged)
		}
	}
}

// markServed records that a view of namespace ns has been served, before
// the answer is read, so that a later purge in ns clears ns:{ns}, the tag
// of its filtered ranges, at the CDN (§8.3 CDN, v0.90: "and ns:{ns} once
// a view of the namespace has been served"; tagFilteredRanges). It holds
// the namespace's lock shared (Postgres) or the writer (SQLite): a purge
// that chose its tags before the mark has committed when it is written,
// and the answer, read after it (read), sees the purge; one that chooses
// them after sees the mark. Each engine writes it once per namespace; a
// failure fails the read, whose answer a purge might then not clear.
func (e *Engine) markServed(ctx context.Context, ns string) error {
	if _, ok := e.served.Load(ns); ok {
		return nil
	}
	err := e.update(context.WithoutCancel(ctx), func(t *tx) error {
		if n := t.nsByName(ns); n == nil || n.purged { // its lock, shared (pglock.go)
			return nil // a purged namespace keeps nothing of it (§5)
		}
		_, err := t.Exec(`INSERT INTO filtered_served (ns) VALUES (?) ON CONFLICT (ns) DO NOTHING`, ns)
		return err
	})
	if err == nil {
		e.served.Store(ns, struct{}{})
	}
	return err
}

func (e *Engine) read1(ctx context.Context, f func(t *tx) error) (err error) {
	defer servertiming.Start(ctx, "db")()
	ctx, span := e.dbSpan(ctx, "core.db.read")
	defer func() { endDBSpan(span, err) }()
	e.stmts.prepare(e.db)
	opts := &sql.TxOptions{ReadOnly: true}
	if e.pg {
		// A read sees one snapshot, as in SQLite's WAL mode: READ
		// COMMITTED would see each statement's own.
		opts.Isolation = sql.LevelRepeatableRead
	}
	if h := e.onReadTx; h != nil {
		h()
	}
	gen := e.trims.Load() // before the snapshot (cacheable)
	idGen := e.ids.gen.Load()
	sqlTx, err := e.db.BeginTx(ctx, opts)
	if err == nil && testStorageFault != nil {
		if err = testStorageFault(); err != nil {
			sqlTx.Rollback()
		}
	}
	if err != nil {
		return err
	}
	defer sqlTx.Rollback()
	defer func() {
		if p := recover(); p != nil {
			err = panicErr(p)
		}
		err = ctxErr(ctx, err)
	}()
	return f(&tx{Tx: sqlTx, ctx: ctx, e: e, now: e.now(), trimGen: gen, idGen: idGen})
}

// ctxErr reports a failure after ctx ended as the context's error: database/sql
// rolls a transaction back when its context is cancelled, so later statements
// fail with sql.ErrTxDone, which is not an internal error.
func ctxErr(ctx context.Context, err error) error {
	if err != nil && ctx.Err() != nil {
		return fmt.Errorf("%w (%v)", ctx.Err(), err)
	}
	return err
}

// panicErr turns a recovered panic (t.must) into an error, keeping a panicked
// error wrapped so constraint violations can be recognised (D.3).
func panicErr(p any) error {
	if pe, ok := p.(error); ok {
		return fmt.Errorf("internal error: %w", pe)
	}
	return fmt.Errorf("internal error: %v", p)
}

// update runs f in a write transaction and commits if it returns nil. A
// panic (t.must) rolls back and is returned as an error, so a failed write
// never leaves its transaction, and the connection, open.
func (e *Engine) update(ctx context.Context, f func(t *tx) error) (err error) {
	defer func() { err = asUnavailable(err) }()
	defer servertiming.Start(ctx, "db")()
	ctx, span := e.dbSpan(ctx, "core.db.update")
	defer func() { endDBSpan(span, err) }()
	rotate, err := e.update1(ctx, f)
	if err == nil && len(rotate) > 0 && e.opt.RotateOnRevoke {
		e.rotateAfterRevoke(rotate)
	}
	return err
}

func (e *Engine) update1(ctx context.Context, f func(t *tx) error) (rotate []string, err error) {
	if !e.pg {
		e.stmts.prepare(e.db)
		if err := e.mu.LockContext(ctx); err != nil {
			return nil, err // it left the queue: nothing was written
		}
		defer e.mu.Unlock()
		rotate, err = e.updateOnce(ctx, f, nil, nil)
		if err != nil && isRemoved(err) && ctx.Err() == nil {
			// It named an author removed since it was cached (another
			// process's purge): again, with the cache forgotten.
			e.ids.forgetAuthors()
			rotate, err = e.updateOnce(ctx, f, nil, nil)
		}
		return rotate, err
	}
	// Postgres: advisory locks instead of the mutex (pglock.go). A
	// transaction that rolled back to take its locks in order, or on a
	// deadlock, a serialization failure (a removed author or grant
	// included) or a shared row's unique violation, runs again.
	var want map[int32]lockMode
	var logs map[int32]bool
	for attempt := 1; ; attempt++ {
		rotate, err = e.updateOnce(ctx, f, want, logs)
		if err == nil || attempt == maxWriteAttempts || !retryable(err) || ctx.Err() != nil {
			return rotate, err
		}
		var rl *errRelock
		if errors.As(err, &rl) {
			want, logs = rl.want, rl.logs
		}
		if isRemoved(err) {
			// It named an author or grant a purge removed meanwhile, or
			// an author cached before (collectShared): again, with the
			// cache forgotten.
			e.ids.forgetAuthors()
		}
	}
}

// updateOnce runs f in one write transaction, first taking the advisory
// locks of want (Postgres), and the log locks of logs at its first append.
func (e *Engine) updateOnce(ctx context.Context, f func(t *tx) error, want map[int32]lockMode, logs map[int32]bool) (rotate []string, err error) {
	var sqlTx *sql.Tx
	gen := e.trims.Load() // before the snapshot (cacheable)
	idGen := e.ids.gen.Load()
	if c := e.commits; c != nil && committingGroup(ctx) && c.take() {
		// A group commit's transaction, on a connection no check queues
		// for (commitPool); on the main pool if none opens (the server's
		// max_connections reached, say).
		if tx, err := c.db.BeginTx(ctx, nil); err == nil {
			sqlTx = tx
			defer c.give()
		} else {
			c.give()
		}
	}
	if sqlTx == nil {
		if sqlTx, err = e.db.BeginTx(ctx, nil); err != nil {
			return nil, err
		}
	}
	t := &tx{Tx: sqlTx, ctx: ctx, e: e, now: e.now(), write: true, notify: map[string]bool{}, wake: map[string]map[string]bool{}, trimGen: gen, idGen: idGen}
	committing := false
	defer func() {
		if p := recover(); p != nil {
			sqlTx.Rollback()
			if !committing {
				e.removeFiles(t.newFiles)
			}
			err = panicErr(p)
		}
		err = ctxErr(ctx, err)
	}()
	t.lockAll(want)
	t.logPlan = logs
	if err := f(t); err != nil {
		sqlTx.Rollback()
		e.removeFiles(t.newFiles)
		return nil, err
	}
	if len(t.sharedAuthors)+len(t.sharedGrants) > 0 {
		t.collectShared()
	}
	if h := e.opt.BeforeCommit; h != nil {
		h(ctx)
	}
	if len(t.tags) > 0 {
		// The second purge, durable with the commit (repurge.go).
		t.queueRepurge()
	}
	inv := t.invalidation()
	if e.pg && inv.meta {
		// Other instances' tailers learn of it at their next poll, however
		// long older transactions hold back the log they follow (tailer.go).
		_, err := t.Tx.Exec(`UPDATE cache_gen SET gen = gen + 1 WHERE id = 1`)
		t.must(err)
	}
	// A write whose ctx is done rolls back, also while database/sql's
	// transaction context, derived from ctx, isn't cancelled yet: a
	// context.WithCancel context is cancelled only after its parent's Done
	// is closed, and Commit checks that context alone (SQLite's driver then
	// commits under context.Background; Postgres's checks ctx). So a write
	// cancelled before it reaches its commit, as by a graceful shutdown's
	// timeout (lifecycle), doesn't commit; one cancelled while it commits
	// may, and is answered as committed (or, on Postgres, as cancelled
	// with its outcome unknown, which the idempotent retry settles, §7.2).
	if t.cancelDue != nil {
		t.cancelDue()
	}
	if ctx.Err() != nil {
		sqlTx.Rollback()
		e.removeFiles(t.newFiles)
		// Reported as ctx's error (ctxErr).
		return nil, sql.ErrTxDone
	}
	e.rc.begin(inv)
	committing = true
	err = sqlTx.Commit()
	if err != nil {
		// Whether it committed may be unknown (a lost connection): the
		// files it stored are left to the sweep.
		e.rc.bump(inv)
		return nil, err
	}
	e.removeFiles(t.dropFiles)
	if t.purgedNSs {
		// Rows go from now on whose seqs and res SQLite may give again: what is
		// cached by them goes, and no transaction older than this commit
		// caches more (cacheable).
		e.trims.Add(1)
		e.cfgMu.Lock()
		e.cfgCache = map[int64]*Config{}
		e.cfgMu.Unlock()
		e.deks.flush()
		select {
		case e.removeDue <- struct{}{}:
		default:
		}
	}
	if t.removedShared {
		// Authors and grants are gone (collectShared): no cache keeps
		// them, and no transaction older than this commit caches an
		// author again (learnAuthor). On SQLite this runs before any
		// other write, under e.mu.
		e.ids.forgetAuthors()
		e.grantRoots.reset()
	}
	// Caches, CDN purges and live readers learn of a write only once it has
	// committed.
	e.invalidate(inv, false)
	if !t.flushEpochKeys {
		for r, k := range t.newEpochKeys {
			e.ekeys.put(r, k)
		}
	}
	if !t.flushDEKs {
		for res, k := range t.newDEKs {
			e.deks.put(res, k)
		}
	}
	if !t.flushDocs {
		for _, d := range t.docPuts {
			e.docs.put(d.id, d.doc)
		}
	}
	if len(t.tags) > 0 {
		e.opt.Purger.PurgeTags(t.tags)
	}
	return t.rotate, nil
}

// invalidation is what a committed write changed that in-memory state must
// learn of: the namespaces whose logs moved, and whether what reads may
// return changed beyond them (readcache.go), with the caches to flush.
type invalidation struct {
	nss []string
	// res are, per namespace of nss, the resources whose logs moved: their
	// live readers are woken (hub.publish). A namespace without a key here
	// wakes every resource reader it has: its change wasn't confined to
	// named resources, or which ones wasn't learnt.
	res                                  map[string][]string
	meta                                 bool
	flushDocs, flushDEKs, flushEpochKeys bool
}

func (t *tx) invalidation() invalidation {
	inv := invalidation{flushDocs: t.flushDocs, flushDEKs: t.flushDEKs, flushEpochKeys: t.flushEpochKeys}
	inv.meta = t.metaChanged || t.flushDocs || t.flushDEKs || t.flushEpochKeys
	for ns := range t.notify {
		inv.nss = append(inv.nss, ns)
		if names, ok := t.wake[ns]; ok && names != nil {
			if inv.res == nil {
				inv.res = map[string][]string{}
			}
			for name := range names {
				inv.res[ns] = append(inv.res[ns], name)
			}
		}
	}
	return inv
}

// invalidate applies a committed write's invalidation: the read cache's
// generations, the document, data key and epoch key caches, and the live
// readers waiting on its namespaces. A local commit calls it right after
// committing, closing the read cache's bracket; on Postgres the tailer
// calls it (seen) for every commit of any instance it sees (tailer.go).
func (e *Engine) invalidate(inv invalidation, seen bool) {
	if seen {
		e.rc.see(inv)
	} else {
		e.rc.bump(inv)
	}
	if inv.flushEpochKeys {
		e.ekeys.flush()
	}
	if inv.flushDEKs {
		e.deks.flush()
	}
	if inv.flushDocs {
		e.docs.flush()
		e.schemaDocs.flush()
	}
	for _, ns := range inv.nss {
		names, ok := inv.res[ns]
		e.hub.publish(ns, names, !ok)
	}
}

func (t *tx) must(err error) {
	if err != nil {
		panic(err)
	}
}

// authorID returns an author's row, inserting it in a write transaction. A
// read transaction (a write's check phase, a dry run) never writes: an
// unknown author is -1, which matches no row.
func (t *tx) authorID(name string) int64 {
	if v, ok := t.e.ids.authors.Load(name); ok {
		return v.(int64)
	}
	var id int64
	err := t.QueryRow(`SELECT author FROM authors WHERE name = ?`, name).Scan(&id)
	if err == nil {
		t.learnAuthor(name, id)
		return id
	}
	if !t.write {
		if !errors.Is(err, sql.ErrNoRows) {
			t.must(err)
		}
		return -1
	}
	// Authors are shared by all namespaces: a concurrent writer on
	// Postgres may insert the same one first.
	t.wrote()
	err = t.QueryRow(`INSERT INTO authors (name) VALUES (?) ON CONFLICT DO NOTHING RETURNING author`, name).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		err = t.QueryRow(`SELECT author FROM authors WHERE name = ?`, name).Scan(&id)
	}
	t.must(err)
	return id
}

func (t *tx) authorName(id int64) string {
	if v, ok := t.e.ids.authorNames.Load(id); ok {
		return v.(string)
	}
	var s string
	t.must(t.QueryRow(`SELECT name FROM authors WHERE author = ?`, id).Scan(&s))
	t.learnAuthor(s, id)
	return s
}

// nsRow is a namespace.
type nsRow struct {
	id            int64
	name          string
	base          sql.NullInt64
	baseAt        sql.NullInt64
	baseConfigSeq sql.NullInt64
	frozen        bool
	purged        bool
	headSeq       sql.NullInt64
	configSeq     int64
}

func (n *nsRow) isBranch() bool { return n.base.Valid }

const nsCols = `ns, name, base, base_at, base_config_seq, frozen, purged, head_seq, config_seq`

func scanNS(row interface{ Scan(...any) error }) (*nsRow, error) {
	n := &nsRow{}
	var cfg sql.NullInt64
	err := row.Scan(&n.id, &n.name, &n.base, &n.baseAt, &n.baseConfigSeq, &n.frozen, &n.purged, &n.headSeq, &cfg)
	n.configSeq = cfg.Int64
	return n, err
}

// nsByName returns the namespace or nil. In a write transaction on Postgres it takes the namespace's lock shared
// (pglock.go).
func (t *tx) nsByName(name string) *nsRow {
	return t.nsByNameLocked(name, lockShared)
}

// nsForWrite is nsByName for a namespace the transaction will change: on
// Postgres it takes the namespace's lock exclusively, not shared
// (pglock.go), before reading it.
func (t *tx) nsForWrite(name string) *nsRow {
	return t.nsByNameLocked(name, lockExclusive)
}

// nsForResources is nsByName for the namespace a resource write or batch
// appends to: on Postgres it takes the namespace's lock shared, so writers
// of other resources run alongside, and the entry is appended under the
// namespace row's lock (appendNS, pglock.go).
func (t *tx) nsForResources(name string) *nsRow {
	n := t.nsByNameLocked(name, lockShared)
	if n != nil && t.locking() {
		t.sharedNS = n.id
	}
	return n
}

// nsForItem is nsForResources for a write of one item, s: the
// namespace's row is read with the item's resource, the resource's head
// and the revision the idempotent-retry lookup looks for (§7.2), in one
// statement (lookupResource). The check reads them all as of the same
// snapshot as before, and records the namespace row as a dependency
// (writeDeps); the item's resource is recorded by the plan's view
// (recheck).
func (t *tx) nsForItem(name string, s *itemState) *nsRow {
	var want *ids.ID
	if exp, ok := expectedIDs(s); ok {
		want = &exp[len(exp)-1]
	}
	n := t.nsByNameWith(name, lockShared, func() *nsRow { return t.lookupResource(name, s.Resource, want, false) })
	if n != nil && t.locking() {
		t.sharedNS = n.id
	}
	return n
}

func (t *tx) nsByNameLocked(name string, mode lockMode) *nsRow {
	return t.nsByNameWith(name, mode, func() *nsRow {
		n, err := scanNS(t.QueryRow(`SELECT `+nsCols+` FROM namespaces WHERE name = ?`, name))
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		t.must(err)
		return n
	})
}

// nsByNameWith is nsByNameLocked reading the row with read, after the
// lock.
func (t *tx) nsByNameWith(name string, mode lockMode, read func() *nsRow) *nsRow {
	if strings.HasPrefix(name, "~") {
		return nil
	}
	if t.locking() {
		// The lock first, then the row as of the lock.
		var id int64
		if v, ok := t.e.ids.nss.Load(name); ok {
			id = v.(int64)
		} else {
			err := t.QueryRow(`SELECT ns FROM namespaces WHERE name = ?`, name).Scan(&id)
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			t.must(err)
			if !t.dirty {
				t.e.ids.nss.Store(name, id)
			}
		}
		t.lockNS(id, mode)
	}
	n := read()
	if n == nil {
		return nil
	}
	t.deps.addNS(n)
	return n
}

// nsByID returns a namespace, taking its lock shared on Postgres. A read
// transaction reads each namespace once (memo.ns); a write transaction
// reads it again each time, head included. For a branch's base, read again
// and again along its chain, see base (chain.go).
func (t *tx) nsByID(id int64) *nsRow {
	return t.nsByIDLocked(id, lockShared)
}

func (t *tx) nsByIDLocked(id int64, mode lockMode) *nsRow {
	t.lockNS(id, mode)
	if n, ok := t.memo.ns[id]; ok {
		t.deps.addNS(&n)
		return &n
	}
	if !t.write {
		// Read with its branch's chain (chain.go).
		if n, ok := t.keptRow(id); ok {
			t.deps.addNS(n)
			return n
		}
	}
	n, err := scanNS(t.QueryRow(`SELECT `+nsCols+` FROM namespaces WHERE ns = ?`, id))
	t.must(err)
	t.deps.addNS(n)
	if !t.write {
		if t.memo.ns == nil {
			t.memo.ns = map[int64]nsRow{}
		}
		t.memo.ns[id] = *n
	}
	return n
}

// config returns the parsed namespace document of an ns_config row.
func (t *tx) config(seq int64) *Config {
	c, err := t.configErr(seq)
	if err != nil {
		panic(err)
	}
	return c
}

// configErr is config, or the error of a stored namespace document this
// version's parser refuses, such as one an earlier draft wrote with a rule
// it no longer takes (*unreadableConfigError). In a transaction that
// purges such a namespace (tx.unreadable), it stands in what a purge
// needs (unreadableConfig).
func (t *tx) configErr(seq int64) (*Config, error) {
	t.e.cfgMu.Lock()
	c, ok := t.e.cfgCache[seq]
	t.e.cfgMu.Unlock()
	if ok {
		return c, nil
	}
	var doc string
	t.must(t.QueryRow(`SELECT doc FROM ns_config WHERE seq = ?`, seq).Scan(&doc))
	parsed := jsonv.MustParse([]byte(doc))
	c, err := t.e.parseStoredConfig(parsed)
	if err != nil {
		if t.unreadable {
			return t.e.unreadableConfig(parsed), nil
		}
		return nil, &unreadableConfigError{seq: seq, err: err}
	}
	if t.cacheable() {
		t.e.cfgMu.Lock()
		t.e.cfgCache[seq] = c
		t.e.cfgMu.Unlock()
	}
	return c, nil
}

// unreadableConfigError is a stored namespace document this version's
// parser refuses: one an earlier draft wrote (Reading this spec: drafts
// promise no compatibility). Its namespace answers 500, but to an
// operator's forced purge (PurgeNamespace), and retention skips it.
type unreadableConfigError struct {
	seq int64
	err error
}

func (e *unreadableConfigError) Error() string {
	return fmt.Sprintf("stored namespace document %d is invalid: %v; an earlier draft wrote it, and this version can't read it: export the namespace with that version, or purge it with an operator's forced purge (?force=1)", e.seq, e.err)
}

func (e *unreadableConfigError) Unwrap() error { return e.err }

// unreadableConfig stands in for a stored namespace document this
// version's parser refuses, in the transaction of its namespace's forced
// purge: its encryption and base alone, so the purge destroys the keys
// and sealed bytes there are, and nothing of the document judges it.
func (e *Engine) unreadableConfig(doc any) *Config {
	m, _ := doc.(map[string]any)
	keep := map[string]any{}
	for _, k := range []string{"encryption", "base"} {
		if v, ok := m[k]; ok {
			keep[k] = v
		}
	}
	c, err := e.parseStoredConfig(keep)
	if err != nil {
		c, _ = e.parseStoredConfig(map[string]any{})
	}
	c.Doc = m
	return c
}

// cacheable reports whether what t reads may be cached by seq or res
// across transactions: no namespace purge has committed since t began, so
// no row it reads is one a purge deleted whose seq a later row may take
// (Engine.trims).
func (t *tx) cacheable() bool { return t.trimGen == t.e.trims.Load() }

func (t *tx) configID(seq int64) ids.ID {
	var b []byte
	t.must(t.QueryRow(`SELECT id FROM ns_config WHERE seq = ?`, seq).Scan(&b))
	return ids.FromBytes(b)
}

func (t *tx) nsLogID(seq int64) ids.ID {
	var b []byte
	t.must(t.QueryRow(`SELECT id FROM ns_log WHERE seq = ?`, seq).Scan(&b))
	return ids.FromBytes(b)
}

// nsLogSeq finds an ns_log entry of a namespace by id.
func (t *tx) nsLogSeq(ns int64, id ids.ID) (int64, bool) {
	var seq int64
	k, b := t.e.idArgs(id[:])
	err := t.QueryRow(`SELECT seq FROM ns_log WHERE ns = ? AND `+t.e.idIs("id"), ns, k, b).Scan(&seq)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false
	}
	t.must(err)
	return seq, true
}

// histRow is a head_history row an entry records: res's head is target as
// of the entry.
type histRow struct{ res, target int64 }

// appendNS appends an entry to a namespace chain (§3.5) and returns its seq
// and id, recording the resource heads it moves (head_history).
//
// On Postgres the chain is appended to at its head as of the namespace's
// log lock (D.8), an advisory lock in a class of its own taken last, just
// before the append, and held through commit: under the namespace's
// exclusive state lock it is never contended; a resource write or batch
// holds that lock only shared (sharedNS), and the log lock orders its
// entry with those of the other resources' writers. Entries therefore
// commit, and their seqs grow, in chain order (pglock.go).
func (t *tx) appendNS(n *nsRow, entry map[string]any, res *int64, targetSeq *int64, configSeq int64, author int64, hist ...histRow) (int64, ids.ID) {
	return t.appendNSMeta(n, entry, nil, res, targetSeq, configSeq, author, hist...)
}

// appendNSMeta is appendNS for an entry with unhashed gesture members
// (§7.4): meta, stored beside the hashed body and merged into the entry
// when it is served (namespaceLog), or nil.
func (t *tx) appendNSMeta(n *nsRow, entry, meta map[string]any, res *int64, targetSeq *int64, configSeq int64, author int64, hist ...histRow) (int64, ids.ID) {
	if t.locking() && t.sharedNS != n.id {
		t.lockNS(n.id, lockExclusive)
	}
	// What doesn't depend on the head first, outside the row's lock.
	body := jsonv.Canonical(entry)
	gestures := metaColumn(meta)
	kind := nsKindCode(entry["kind"].(string))
	storedBody, created := t.storedEntry(entry, body, res, targetSeq)
	// An entry without a grant names no grant column: grant_id, NULL
	// either way.
	var grantRef, via any
	grantCol := "grant_id"
	if g := t.grants[author]; g != nil && t.serverWrites == 0 {
		// Encrypted if the configuration in force after the entry
		// encrypts at rest: a namespace's first entry has none before it.
		_, grantRef = t.storeGrant(g, t.config(configSeq).level >= levelAtRest)
		grantCol = "grant_ref"
		via = grantVia(g)
	}
	noAuth := t.noAuth(author)
	if entry["kind"] != "purge-ns" {
		// A purge destroys the keys and their counts (purgeNSNow).
		t.reserveEntries(n, configSeq, 1)
	}
	rs, ts := make([]int64, len(hist)), make([]int64, len(hist))
	for i, h := range hist {
		rs[i], ts[i] = h.res, h.target
	}
	t.lockLog(n.id)
	prev, prevSeq := t.logHeadOf(n)
	id := ids.Hash(prev, body)
	var seq int64
	if t.e.pg {
		// One statement: the entry, the namespace's head and the heads it
		// moves, so the log lock is held for a single round trip and the
		// commit.
		seq = t.mustInsert(`WITH l AS (INSERT INTO ns_log (ns, id, prev_seq, kind, res, target_seq, body, config_seq, author, created, `+grantCol+`, no_auth, gestures, via)
				VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?) RETURNING seq),
			u AS (UPDATE namespaces SET head_seq = (SELECT seq FROM l), head_id = ?, config_seq = ? WHERE ns = ?),
			h AS (INSERT INTO head_history (res, ns_seq, target_seq) SELECT v.res, l.seq, v.target FROM l, unnest(?::bigint[], ?::bigint[]) AS v(res, target))
			SELECT seq FROM l`,
			n.id, id[:], prevSeq, kind, nullInt(res), nullInt(targetSeq), storedBody, configSeq, author, created, grantRef, noAuth, gestures, via,
			id[:], configSeq, n.id, rs, ts)
	} else {
		seq = t.mustInsert(`INSERT INTO ns_log (ns, id, prev_seq, kind, res, target_seq, body, config_seq, author, created, `+grantCol+`, no_auth, gestures, via) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?) RETURNING seq`,
			n.id, id[:], prevSeq, kind, nullInt(res), nullInt(targetSeq), storedBody, configSeq, author, created, grantRef, noAuth, gestures, via)
		_, err := t.Exec(`UPDATE namespaces SET head_seq = ?, head_id = ?, config_seq = ? WHERE ns = ?`, seq, id[:], configSeq, n.id)
		t.must(err)
		for _, h := range hist {
			_, err := t.Exec(`INSERT INTO head_history (res, ns_seq, target_seq) VALUES (?,?,?)`, h.res, seq, h.target)
			t.must(err)
		}
	}
	n.headSeq = sql.NullInt64{Int64: seq, Valid: true}
	if t.logHeads != nil {
		t.logHeads[n.id] = logHead{seq, id}
	}
	t.lastNS = seq
	if n.configSeq != configSeq {
		t.metaChanged = true
	}
	n.configSeq = configSeq
	t.notify[n.name] = true
	t.wakeFor(n.name, entry)
	return seq, id
}

// wakeFor records the resource live readers an entry appended to ns's log
// wakes after commit (invalidation): those it names, or all of the
// namespace's for an entry that names none.
func (t *tx) wakeFor(ns string, entry map[string]any) {
	names, ok := entryResources(entry)
	cur, seen := t.wake[ns]
	switch {
	case !ok:
		t.wake[ns] = nil
		return
	case seen && cur == nil:
		return // already the whole namespace
	case cur == nil:
		cur = map[string]bool{}
		t.wake[ns] = cur
	}
	for _, name := range names {
		cur[name] = true
	}
}

// entryResources returns the resources whose reads a namespace entry may
// change: the one a head, tombstone, purge or prune names, or a batch's
// items'. ok is false for any other entry (config, purge-ns, branch, a
// batch with a config change): it may change what a read of any of the
// namespace's resources returns.
func entryResources(entry map[string]any) (names []string, ok bool) {
	switch entry["kind"] {
	case "head", "tombstone", "purge", "prune":
		name, ok := entry["resource"].(string)
		return []string{name}, ok
	case "batch":
		items, _ := entry["entries"].([]any)
		for _, it := range items {
			m, _ := it.(map[string]any)
			name, ok := m["resource"].(string)
			if !ok || (m["kind"] != "head" && m["kind"] != "tombstone") {
				return nil, false
			}
			names = append(names, name)
		}
		return names, true
	}
	return nil, false
}

// logHeadOf reads n's chain head once its log lock is held, into
// n.headSeq, and returns its id and seq (nil for an empty chain).
func (t *tx) logHeadOf(n *nsRow) (*ids.ID, any) {
	var headID []byte
	if h, ok := t.logHeads[n.id]; ok && (t.logLocks[lockKey(n.id)] || t.locks[lockKey(n.id)] == lockExclusive) {
		// The head this transaction appended or read last, under the log
		// lock it still holds (group commit), or under the namespace's
		// lock held exclusively, which stands for it (lockLog).
		n.headSeq, headID = sql.NullInt64{Int64: h.seq, Valid: true}, h.id[:]
		if validateBoth {
			// The oracle: the head as the database has it now.
			var seq sql.NullInt64
			var id []byte
			t.must(t.uncounted(`SELECT head_seq, head_id FROM namespaces WHERE ns = ?`, n.id).Scan(&seq, &id))
			if seq != n.headSeq || !bytes.Equal(id, headID) {
				panic(fmt.Errorf("the log head known of namespace %d is %d, the database has %v", n.id, h.seq, seq))
			}
		}
	} else {
		t.must(t.QueryRow(`SELECT head_seq, head_id FROM namespaces WHERE ns = ?`, n.id).Scan(&n.headSeq, &headID))
		t.forget() // read after the log lock
	}
	if !n.headSeq.Valid {
		return nil, nil
	}
	// head_id is NULL in rows from before the column.
	p := ids.FromBytes(headID)
	if headID == nil {
		p = t.nsLogID(n.headSeq.Int64)
	}
	return &p, n.headSeq.Int64
}

// nsAppend is a namespace entry to append (appendNSMany): as appendNS's
// arguments.
type nsAppend struct {
	entry       map[string]any
	meta        map[string]any // unhashed gesture members (appendNSMeta), or nil
	res, target *int64
	author      int64
	grant       *grant.Grant // the grant the entry was written under (entryGrant), or nil
	hist        []histRow
}

// appendNSMany is appendNS for several entries of one namespace, without
// a config change, appended in order in one statement (Postgres; group
// commit, groupcommit.go). Each entry's id covers the one before it
// (§3.5), so all are computed from the head as of the log lock; their seqs
// are drawn together and given out in ascending order, so they grow along
// the chain as appendNS's do. It returns their ids.
func (t *tx) appendNSMany(n *nsRow, configSeq int64, as []nsAppend) []ids.ID {
	if t.locking() && t.sharedNS != n.id {
		t.lockNS(n.id, lockExclusive)
	}
	k := len(as)
	t.reserveEntries(n, configSeq, int64(k))
	bodies, stored := make([][]byte, k), make([]*string, k)
	kinds, authors := make([]int64, k), make([]int64, k)
	created := make([]*int64, k)
	res, targets := make([]*int64, k), make([]*int64, k)
	grantRefs := make([]*int64, k)
	noAuth := make([]*int64, k)
	gestures, vias := make([]*string, k), make([]*string, k)
	var hord, hres, htarget []int64
	for i, a := range as {
		bodies[i] = jsonv.Canonical(a.entry)
		if sb, sc := t.storedEntry(a.entry, bodies[i], a.res, a.target); sb != nil {
			b, c := sb.(string), sc.(int64)
			stored[i], created[i] = &b, &c
		}
		if g, ok := metaColumn(a.meta).(string); ok {
			gestures[i] = &g
		}
		kinds[i] = int64(nsKindCode(a.entry["kind"].(string)))
		authors[i], res[i], targets[i] = a.author, a.res, a.target
		if a.grant != nil && t.serverWrites == 0 {
			// Each entry its own grant (§7.4): one author may write under several.
			_, ref := t.storeGrant(a.grant, t.config(configSeq).level >= levelAtRest)
			grantRefs[i] = &ref
			if v, ok := grantVia(a.grant).(string); ok {
				vias[i] = &v
			}
		}
		if t.noAuth(a.author) != nil {
			one := int64(1)
			noAuth[i] = &one
		}
		for _, h := range a.hist {
			hord, hres, htarget = append(hord, int64(i+1)), append(hres, h.res), append(htarget, h.target)
		}
	}
	t.lockLog(n.id)
	prev, prevSeq := t.logHeadOf(n)
	out := make([]ids.ID, k)
	idBytes := make([][]byte, k)
	for i := range as {
		out[i] = ids.Hash(prev, bodies[i])
		idBytes[i] = out[i][:]
		prev = &out[i]
	}
	t.wrote()
	rows, err := t.Query(`WITH v AS (SELECT * FROM unnest(?::bytea[], ?::smallint[], ?::bigint[], ?::bigint[], ?::text[], ?::bigint[], ?::bigint[], ?::bigint[], ?::smallint[], ?::text[], ?::text[])
				WITH ORDINALITY AS v(id, kind, res, target_seq, body, created, author, grant_ref, no_auth, gestures, via, ord)),
			r AS MATERIALIZED (SELECT nextval(pg_get_serial_sequence('ns_log', 'seq')) AS seq FROM generate_series(1, ?::int)),
			s AS (SELECT seq, row_number() OVER (ORDER BY seq) AS ord FROM r),
			c AS (SELECT v.*, s.seq, COALESCE(lag(s.seq) OVER (ORDER BY v.ord), ?::bigint) AS prev_seq FROM v JOIN s USING (ord)),
			l AS (INSERT INTO ns_log (seq, ns, id, prev_seq, kind, res, target_seq, body, config_seq, author, created, grant_ref, no_auth, gestures, via)
				SELECT seq, ?, id, prev_seq, kind, res, target_seq, body, ?, author, created, grant_ref, no_auth, gestures, via FROM c ORDER BY ord RETURNING seq),
			u AS (UPDATE namespaces SET head_seq = (SELECT max(seq) FROM l), head_id = ?, config_seq = ? WHERE ns = ?),
			h AS (INSERT INTO head_history (res, ns_seq, target_seq)
				SELECT x.res, c.seq, x.target FROM unnest(?::bigint[], ?::bigint[], ?::bigint[]) AS x(ord, res, target) JOIN c USING (ord))
			SELECT seq FROM c ORDER BY ord`,
		idBytes, kinds, res, targets, stored, created, authors, grantRefs, noAuth, gestures, vias, k, prevSeq,
		n.id, configSeq, idBytes[k-1], configSeq, n.id, hord, hres, htarget)
	t.must(err)
	var seqs []int64
	for rows.Next() {
		var seq int64
		t.must(rows.Scan(&seq))
		seqs = append(seqs, seq)
	}
	t.must(rows.Err())
	rows.Close()
	if len(seqs) != k {
		panic(fmt.Errorf("appended %d namespace entries, want %d", len(seqs), k))
	}
	last := seqs[k-1]
	n.headSeq = sql.NullInt64{Int64: last, Valid: true}
	if t.logHeads != nil {
		t.logHeads[n.id] = logHead{last, out[k-1]}
	}
	t.lastNS = last
	if n.configSeq != configSeq {
		t.metaChanged = true
	}
	n.configSeq = configSeq
	t.notify[n.name] = true
	for _, a := range as {
		t.wakeFor(n.name, a.entry)
	}
	return out
}

// grantVia is ns_log.via for an entry written under g: the canonical JSON
// array of its blocks' delegatees in order, as the verified principal's
// via (§6.4.1, §C.1) and revisions.via (writtenBy) record them, or NULL
// when there are none. Served unhashed with the entry (§7.4); entries the
// server writes itself record none, nor do entries from before the column.
func grantVia(g *grant.Grant) any {
	var via []any
	for _, b := range g.Blocks {
		if b.Via != "" {
			via = append(via, b.Via)
		}
	}
	if len(via) == 0 {
		return nil
	}
	return string(jsonv.Canonical(via))
}

// noAuth is ns_log.no_auth for an entry by author: 1 if it is written on
// a request made while authentication is disabled, so it serves
// "grant": null (§1, §7.4), NULL otherwise. The server's own entries
// (serverWrites > 0) record neither a grant nor null: they serve none.
func (t *tx) noAuth(author int64) any {
	if t.unauth[author] && t.serverWrites == 0 {
		return int64(1)
	}
	return nil
}

// asServer runs f, whose namespace entries are the server's own, such as
// propagated purges (§8.3): they record no grant (§7.4).
func (t *tx) asServer(f func()) {
	t.serverWrites++
	defer func() { t.serverWrites-- }()
	f()
}

// metaColumn is ns_log.gestures for an entry's unhashed gesture members:
// their canonical JSON, or NULL for none.
func metaColumn(meta map[string]any) any {
	if len(meta) == 0 {
		return nil
	}
	return string(jsonv.Canonical(meta))
}

func nullInt(p *int64) any {
	if p == nil {
		return nil
	}
	return *p
}

func formatTime(ms int64) string {
	return time.UnixMilli(ms).UTC().Format("2006-01-02T15:04:05.000Z")
}

// docCache caches documents by revision id: an id determines its document
// everywhere (§3.3). Values are canonical bytes.
// docCache keeps canonical documents by revision id, bounded by their
// total size (Options.DocCacheBytes) as well as their number, evicting the
// least recently used: a count alone let 4,096 documents of 4 MiB hold
// 16 GiB.
type docCache struct {
	mu  sync.Mutex
	lru lru.Cache[ids.ID, []byte]
}

// maxDocCacheEntries bounds the documents kept whatever their size, for
// the map's own overhead; defaultDocCacheBytes is Options.DocCacheBytes'
// default.
const (
	maxDocCacheEntries   = 1 << 20
	defaultDocCacheBytes = 256 << 20
)

func newDocCache(bytes int) *docCache {
	return &docCache{lru: lru.Cache[ids.ID, []byte]{MaxEntries: maxDocCacheEntries, MaxBytes: bytes}}
}

// parsedCache keeps parsed schema revisions by id (schemaRevIn), shared and
// never modified: writes typed by the same schemas parse them once.
type parsedCache struct {
	mu  sync.Mutex
	max int
	m   map[ids.ID]any
}

func newParsedCache(max int) *parsedCache { return &parsedCache{max: max, m: map[ids.ID]any{}} }

func (c *parsedCache) get(id ids.ID) (any, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.m[id]
	return v, ok
}

func (c *parsedCache) flush() {
	c.mu.Lock()
	c.m = map[ids.ID]any{}
	c.mu.Unlock()
}

func (c *parsedCache) put(id ids.ID, v any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.m) >= c.max {
		for k := range c.m { // random eviction
			delete(c.m, k)
			if len(c.m) < c.max*3/4 {
				break
			}
		}
	}
	c.m[id] = v
}

func (c *docCache) get(id ids.ID) ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lru.Get(id)
}

func (c *docCache) put(id ids.ID, b []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lru.Put(id, b, len(b))
}

// cacheDoc caches a document by revision id: at once in a read transaction,
// after commit in a write transaction, so a write that rolls back never
// reaches the cache.
func (t *tx) cacheDoc(id ids.ID, doc []byte) {
	if t.write {
		t.docPuts = append(t.docPuts, docPut{id, doc})
		return
	}
	t.e.docs.put(id, doc)
}

func (c *docCache) flush() {
	c.mu.Lock()
	c.lru.Flush()
	c.mu.Unlock()
}

// FlushCaches drops in-memory document caches, so reads fold from storage
// (tests, and after restoring archived history), and parsed namespace
// documents.
func (e *Engine) FlushCaches() {
	e.docs.flush()
	e.schemaDocs.flush()
	e.cfgMu.Lock()
	e.cfgCache = map[int64]*Config{}
	e.cfgMu.Unlock()
}
