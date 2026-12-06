package derived

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/middle-management/patchlog/internal/client"
	"github.com/middle-management/patchlog/internal/follow"
	"github.com/middle-management/patchlog/internal/seal"
)

// ErrSkip is returned by FetchDoc for a resource that is not content to a
// consumer (the keyring of an e2e namespace) or that the service cannot
// read (an e2e namespace without a keyring recipient key, or a revision
// sealed under an epoch its grant gets no key for, which also matches
// follow.LacksKey). Consumers treat it as "no document", never as
// ciphertext to consume.
var ErrSkip = errors.New("derived: not readable content")

// Info is what the services need of a namespace's encryption.
type Info struct {
	Level string // encryption.level ("" if none)
	Epoch int    // encryption.epoch of a sealed or e2e namespace (default 1)
	Pad   bool   // encryption.pad: sealed payloads are padded (§E.2.2)
	// HistoryEpochs is encryption.historyEpochs: how many epochs before
	// the current one readers get keys for (§E.2.3), when HistoryCapped;
	// all of them without it (§7.4).
	HistoryEpochs int
	HistoryCapped bool
}

// Protected reports whether views derived from the namespace are sealed.
func (i Info) Protected() bool { return Protected(i.Level) }

// InfoOf reads Info from a namespace document.
func InfoOf(doc map[string]any) Info {
	enc, _ := doc["encryption"].(map[string]any)
	lv, _ := enc["level"].(string)
	in := Info{Level: lv}
	in.Pad, _ = enc["pad"].(bool)
	if Protected(lv) {
		in.Epoch = 1
		if f, ok := enc["epoch"].(float64); ok && f >= 1 {
			in.Epoch = int(f)
		}
		if f, ok := enc["historyEpochs"].(float64); ok && f >= 0 {
			in.HistoryEpochs, in.HistoryCapped = int(f), true
		}
	}
	return in
}

// Status is a followed namespace's encryption state as a service reports
// it (GET /_status).
type Status struct {
	NS      string `json:"ns"`
	Level   string `json:"level,omitempty"`
	Epoch   int    `json:"epoch,omitempty"`
	Sealed  bool   `json:"sealed"`           // derived views are served sealed
	Skipped bool   `json:"skipped"`          // the service does not consume it
	Reason  string `json:"reason,omitempty"` // why it is skipped (or partly read)
}

// Keys tracks the encryption of the namespaces a service follows, fetches
// the epoch keys that seal its views, and reads e2e documents. It is safe
// for concurrent use.
type Keys struct {
	c         *client.Client
	recipient *seal.PrivateKey
	e2e       *client.E2E // nil without a recipient key

	mu      sync.Mutex
	info    map[string]Info
	epoch   map[string][]byte // kid → K_e
	reasons map[string]string // ns → why it is skipped or partly read
	skipped map[string]bool
	lacks   map[string]bool // ns → skipped for want of keys, not for now (Check)
	checked map[string]Info // ns → the level and epoch its last Check judged (Recheck)
	// failed holds, by kid, why EpochKey last failed to get a key and
	// until when it answers that again without asking POST /keys: every
	// query or listing over a value under that epoch asks for its key,
	// and /keys draws from the principal's exchangeRate (§E.2.3, §6.6).
	failed map[string]keyFailure
}

// keyFailure is a failed EpochKey, answered again until until.
type keyFailure struct {
	err   error
	until time.Time
}

// keyRetry is how long EpochKey answers a failure that lasts until the
// configuration changes (not Retryable: no key for the grant, a signer
// the service doesn't trust, a refusal) again before it asks POST /keys
// anew. A config change the follower delivers (Observe) or a Forget
// clears it at once.
var keyRetry = time.Second

// failureHold is how long EpochKey answers err again without asking: a
// lasting failure for keyRetry, a 429 until its Retry-After (§6.6), at
// most keyRetry when it has none; any other failure, which asking again
// may mend at once (the core unreachable, a 5xx), not at all.
func failureHold(err error) time.Duration {
	var ae *client.APIError
	switch {
	case !Retryable(err):
		return keyRetry
	case errors.As(err, &ae) && ae.Status == 429:
		if ae.RetryAfter > 0 {
			return ae.RetryAfter
		}
		return keyRetry
	}
	return 0
}

// NewKeys returns a tracker reading with c. recipient is the service's
// X-Wing private key: it unwraps keys that POST /keys wraps to the grant's
// enc, and makes e2e namespaces readable (the keyring must name its public
// key, in entries signed by a key c trusts for the namespace,
// client.WithTrustedKeyringSigners). It may be nil.
func NewKeys(c *client.Client, recipient *seal.PrivateKey) *Keys {
	k := &Keys{c: c, info: map[string]Info{}, epoch: map[string][]byte{}, reasons: map[string]string{}, skipped: map[string]bool{}, lacks: map[string]bool{},
		checked: map[string]Info{}, failed: map[string]keyFailure{}}
	if recipient != nil {
		k.e2e = c.E2E(recipient).WithoutValidation()
	}
	k.recipient = recipient
	return k
}

// CanReadE2E reports whether the service holds a keyring recipient key.
func (k *Keys) CanReadE2E() bool { return k.e2e != nil }

// Info returns ns's encryption, reading the namespace document at its head
// the first time (a sealed one needs the client's keys).
func (k *Keys) Info(ctx context.Context, ns string) (Info, error) {
	k.mu.Lock()
	in, ok := k.info[ns]
	k.mu.Unlock()
	if ok {
		return in, nil
	}
	in, err := k.readInfo(ctx, ns)
	if err != nil {
		return in, err
	}
	k.mu.Lock()
	k.info[ns] = in
	k.mu.Unlock()
	return in, nil
}

// readInfo reads ns's encryption from the namespace document at its head.
func (k *Keys) readInfo(ctx context.Context, ns string) (Info, error) {
	lv, err := k.c.EncryptionLevel(ctx, ns)
	if err != nil {
		return Info{}, err
	}
	in := Info{Level: lv}
	if Protected(lv) {
		h, err := k.c.NSHead(ctx, ns)
		if err != nil {
			return in, err
		}
		d, err := k.c.NSDoc(ctx, ns, h.ID)
		if err != nil {
			return in, err
		}
		in = InfoOf(d.Value)
	}
	return in, nil
}

// Observe records the namespace document a follower delivered with a
// config change (the level or epoch may have changed).
func (k *Keys) Observe(ns string, doc map[string]any) {
	k.mu.Lock()
	k.info[ns] = InfoOf(doc)
	k.forgetFailures(ns)
	k.mu.Unlock()
}

// forgetFailures drops the failures EpochKey holds for ns's kids. k.mu is
// held.
func (k *Keys) forgetFailures(ns string) {
	for kid := range k.failed {
		if n, _, err := seal.ParseKid(kid); err == nil && n == ns {
			delete(k.failed, kid)
		}
	}
}

// Forget drops what is known of ns and its epoch keys (after a purge-ns,
// whose keys the core destroys).
func (k *Keys) Forget(ns string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	delete(k.info, ns)
	k.forgetFailures(ns)
	for kid := range k.epoch {
		if n, _, err := seal.ParseKid(kid); err == nil && n == ns {
			delete(k.epoch, kid)
		}
	}
}

// EpochKey returns K_e of epoch epoch of ns: from POST /ns/{ns}/keys with
// the service's grant (which must read the whole namespace: per-resource
// keys can't seal a view), unwrapped with the recipient key if wrapped; for
// an e2e namespace, relayed from or read in the keyring, in an entry
// signed by a key the service trusts to distribute keys (client.E2E.SealKey,
// §E.3.2), for every epoch alike: it seals views and hands out K_r under
// it. A key /keys gives an e2e namespace without such a signature is never
// taken (§E.2.6: it counts as no key). ns's encryption is read first if it
// isn't known yet (Info), so an e2e namespace is never taken for a sealed
// one. A failure is answered again for keyRetry without asking anew.
func (k *Keys) EpochKey(ctx context.Context, ns string, epoch int) ([]byte, error) {
	kid := seal.Kid(ns, epoch)
	k.mu.Lock()
	key := k.epoch[kid]
	in, known := k.info[ns]
	f, failed := k.failed[kid]
	k.mu.Unlock()
	if key != nil {
		return key, nil
	}
	if failed && time.Now().Before(f.until) {
		return nil, f.err
	}
	var err error
	if !known {
		if in, err = k.Info(ctx, ns); err != nil {
			return nil, err
		}
	}
	key, err = k.fetchEpochKey(ctx, ns, kid, epoch, in)
	k.mu.Lock()
	defer k.mu.Unlock()
	if err != nil {
		if d := failureHold(err); d > 0 {
			k.failed[kid] = keyFailure{err: err, until: time.Now().Add(d)}
		}
		return nil, err
	}
	delete(k.failed, kid)
	k.epoch[kid] = key
	return key, nil
}

// fetchEpochKey is EpochKey without the cache.
func (k *Keys) fetchEpochKey(ctx context.Context, ns, kid string, epoch int, in Info) ([]byte, error) {
	if in.Level != LevelE2E {
		return k.plainEpochKey(ctx, ns, kid, epoch)
	}
	if k.e2e == nil {
		return nil, fmt.Errorf("%w: %s (no keyring recipient key)", client.ErrNoKeys, kid)
	}
	// Every epoch, the current one's and earlier ones', is a keyring
	// epoch: a namespace is e2e from its creation (Addendum E Levels,
	// v0.78), and a key /keys gives in an entry whose sig doesn't verify
	// under a signing key the service trusts is no key (§E.2.6, §E.3.2).
	return k.e2e.SealKey(ctx, kid)
}

// plainEpochKey takes K_e of kid from POST /ns/{ns}/keys: the entry with
// neither a name nor a sender, raw or wrapped to the grant's enc in base
// mode (§E.2.3).
func (k *Keys) plainEpochKey(ctx context.Context, ns, kid string, epoch int) ([]byte, error) {
	got, err := k.c.FetchKeys(ctx, ns, []int{epoch}, nil)
	if err != nil {
		return nil, err
	}
	var key []byte
	for _, e := range got {
		// A K_r (name) or a relayed keyring entry (from, §E.3.2)
		// can't seal a view.
		if e.Kid != kid || e.Resource != "" || e.From != "" {
			continue
		}
		key = e.Key
		if key == nil {
			if k.recipient == nil {
				// Lacking, as no key is (§A.4, §E.2.6).
				return nil, fmt.Errorf("%w: %s is wrapped to the grant's enc and no recipient key is configured", client.ErrNoKeys, kid)
			}
			if key, err = seal.UnwrapKey(k.recipient, e.Wrapped); err != nil {
				return nil, fmt.Errorf("derived: unwrapping %s: %w", kid, err)
			}
		}
	}
	if key == nil {
		return nil, fmt.Errorf("%w: the grant gets no epoch key %s (a per-resource grant can't seal views)", client.ErrNoKeys, kid)
	}
	return key, nil
}

// Current returns ns's Info and, for a sealed or e2e namespace, the Key
// that seals views derived from it now.
func (k *Keys) Current(ctx context.Context, ns string) (Info, Key, error) {
	in, err := k.Info(ctx, ns)
	if err != nil || !in.Protected() {
		return in, Key{}, err
	}
	key, err := k.EpochKey(ctx, ns, in.Epoch)
	return in, Key{NS: ns, Epoch: in.Epoch, K: key, Pad: in.Pad, E3: in.Level == LevelE2E}, err
}

// ErrUnjudged is KeyAt asked for the key of an epoch that isn't known (0
// or less): the epoch of a revision the service hasn't judged, which it
// seals nothing derived from (§E.2.6 Per-entry sealing: "until it can
// judge it, the service seals nothing derived from that revision").
var ErrUnjudged = errors.New("derived: the epoch isn't judged: nothing is sealed under it")

// KeyAt returns the Key that seals views derived from revisions of ns
// served under epoch (§E.2.6): that epoch's key K_e, with ns's padding as
// it is now (padding follows the source namespace, §E.2.6). An epoch that
// isn't known (0 or less) is ErrUnjudged, never the epoch current now: a
// caller judges it first, or serves the entry by name only.
func (k *Keys) KeyAt(ctx context.Context, ns string, epoch int) (Key, error) {
	if epoch <= 0 {
		return Key{}, ErrUnjudged
	}
	in, err := k.Info(ctx, ns)
	if err != nil {
		return Key{}, err
	}
	key, err := k.EpochKey(ctx, ns, epoch)
	return Key{NS: ns, Epoch: epoch, K: key, Pad: in.Pad, E3: in.Level == LevelE2E}, err
}

// EpochOf is the epoch of kid, "{ns}#{e}", the kid of a sealed document
// or op as served (client.Doc.Kid): the epoch the revision is served
// under, which views derived from it are sealed under (§E.2.2, §E.2.6).
// It is 0, not known, for a kid that doesn't parse, for "" (a document
// served in the clear, or by a server from before the kid was kept, or at
// E3 one whose sealed op is a base's, its pl.ns naming the base: §E.3.1,
// client.E2EDoc.Kid) and for one naming another namespace than ns: a
// base's, for content a branch reads through, whose epochs aren't ns's. Views take the epoch
// current when they are sealed for those (Keys.KeyAt), as a prune
// snapshot of such a revision takes the epoch in force (§E.3.1).
func EpochOf(ns, kid string) int {
	kns, e, err := seal.ParseKid(kid)
	if err != nil || kns != ns || e < 1 {
		return 0
	}
	return e
}

// ResourceKey is a per-resource key K_r of one epoch.
type ResourceKey struct {
	Kid      string // "{ns}#{e}"
	Resource string
	Key      []byte
}

// ResourceKeys derives K_r of ns/name (§E.2.1) for every epoch a reader
// gets keys for: the current one and, with encryption.historyEpochs h, the
// h before it (all if unset, §E.2.3), as far as the service holds their
// epoch keys. It returns nothing for a namespace that is neither sealed
// nor e2e, and an error only if not even the current epoch's key is
// available.
func (k *Keys) ResourceKeys(ctx context.Context, ns, name string) ([]ResourceKey, error) {
	in, err := k.Info(ctx, ns)
	if err != nil || !in.Protected() {
		return nil, err
	}
	first := 1
	if in.HistoryCapped {
		first = max(1, in.Epoch-in.HistoryEpochs)
	}
	var out []ResourceKey
	for e := in.Epoch; e >= first; e-- {
		ke, err := k.EpochKey(ctx, ns, e)
		if err != nil {
			if e == in.Epoch {
				return nil, err
			}
			continue // an epoch the service holds no key for
		}
		kr, err := seal.ResourceKey(ke, ns, name)
		if err != nil {
			return nil, err
		}
		out = append(out, ResourceKey{Kid: seal.Kid(ns, e), Resource: name, Key: kr})
	}
	return out, nil
}

// Check decides whether the service can consume ns. It returns "" if it
// can, else why not; permanent means retrying won't help without a new
// configuration (an e2e namespace and no recipient key), and retry that
// the epoch key couldn't be fetched for a reason asking again may mend
// (Retryable: the core unreachable, a 5xx, a 408, a 429), rather than the
// service's keys as configured: ns is skipped all the same (nothing is
// consumed that can't be decrypted or sealed), but a consumer waiting for
// it keeps waiting. A skip without retry is for want of keys (Skip):
// client.ErrNoKeys, an e2e namespace and no recipient key, a 4xx other
// than 408 and 429 from /keys, or a key the service can't unwrap. partial (an e2e namespace
// whose documents can't be read, which a tree service may still follow
// for heads) is reported when allowPartial and is not a skip. A purged
// namespace is consumed: its follower learns of the purge.
func (k *Keys) Check(ctx context.Context, ns string, allowPartial bool) (reason string, permanent, retry bool) {
	in, err := k.Info(ctx, ns)
	if err == nil {
		k.mu.Lock()
		k.checked[ns] = in
		k.mu.Unlock()
	}
	switch {
	case err != nil && errors.Is(err, client.ErrNoKeys):
		reason = "sealed namespace and the service has no keys for it: " + err.Error()
	case err != nil:
		// Not an encryption problem (e.g. the core is unreachable): the
		// follower's own retries report it.
		k.setReason(ns, "", false, false)
		return "", false, false
	case in.Level == LevelE2E && k.e2e == nil:
		if allowPartial {
			k.setReason(ns, "e2e namespace and no keyring recipient key: documents are not read", false, false)
			return "", false, false
		}
		reason, permanent = "e2e namespace and no keyring recipient key configured", true
	case in.Protected():
		_, err := k.EpochKey(ctx, ns, in.Epoch)
		if err != nil && !Retryable(err) && !client.IsPurged(err) {
			// The epoch in names may be one a rotation has replaced
			// since it was read (§E.2.4): Info's, read before the
			// follower that would deliver the rotation runs, or the
			// config entry a follower behind the head delivers. A grant
			// without nbf gets the current epoch's key only (§E.2.3), so
			// /keys gives none of the epoch replaced: the service isn't
			// one that lacks the namespace's keys (§A.4, §E.2.6), and,
			// skipped, it would stop following it, and purge its results
			// (§A.1), for a key it needs no longer, for good where no
			// query had fetched that key before. Judged again against
			// the epoch current now.
			if now, ok := k.rotatedSince(ctx, ns, in); ok {
				in = now
				_, err = k.EpochKey(ctx, ns, in.Epoch)
			}
		}
		if client.IsPurged(err) {
			// Its keys are destroyed with its content (§8.5): the
			// follower learns of the purge, and nothing is left to seal.
			k.setReason(ns, "", false, false)
			return "", false, false
		}
		if err != nil {
			reason = "cannot obtain the epoch key to seal derived views: " + err.Error()
			retry = Retryable(err)
		}
	}
	k.setReason(ns, reason, reason != "", reason != "" && !retry)
	return reason, permanent, retry
}

// rotatedSince reads ns's encryption anew and, where a rotation has moved
// its epoch past in's since in was read, records it, as Info and Check
// would have read it now, and returns it. A follower delivering a config
// entry older than it records that one (Observe), and Recheck judges it
// again.
func (k *Keys) rotatedSince(ctx context.Context, ns string, in Info) (Info, bool) {
	now, err := k.readInfo(ctx, ns)
	if err != nil || now.Level != in.Level || now.Epoch <= in.Epoch {
		return in, false
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if cur, ok := k.info[ns]; !ok || cur.Level != now.Level || cur.Epoch < now.Epoch {
		k.info[ns] = now
	}
	k.checked[ns] = now
	return now, true
}

// Recheck is Check for a namespace being followed, after its follower
// delivered a config change (Observe) that changed its level or its epoch
// since it was last checked: a raise to sealed (Addendum E Levels; a
// namespace is e2e only from its creation, v0.78), or a rotation (§E.2.4: at E3, one that
// leaves the service out of the new epoch's readers), whose keys the
// service lacks as configured skips it as Check does when the follower
// starts, so its queries answer 404 as after a restart (§A.4, §E.2.6),
// and lacks tells the caller to stop following it. A failure asking again
// may mend leaves it consumed: its queries answer 503 behind until the
// key is had, as before the change. A config change that keeps the level
// and the epoch needs no keys of its own.
func (k *Keys) Recheck(ctx context.Context, ns string, allowPartial bool) (reason string, lacks bool) {
	k.mu.Lock()
	in, known := k.info[ns]
	was, checked := k.checked[ns]
	k.mu.Unlock()
	if known && checked && in.Level == was.Level && (!in.Protected() || in.Epoch == was.Epoch) {
		return "", false
	}
	reason, _, retry := k.Check(ctx, ns, allowPartial)
	switch {
	case reason == "":
		return "", false
	case retry:
		k.setReason(ns, "", false, false)
		return reason, false
	}
	return reason, true
}

// Retryable reports a failure to fetch keys that asking again may mend:
// the core unreachable or the connection cut (a transport error), or its
// 5xx, 408 or 429 (§A.4). Not the service's configuration: no key for its
// grant (client.ErrNoKeys), none to unwrap one with, or another 4xx.
func Retryable(err error) bool {
	return !errors.Is(err, client.ErrNoKeys) && client.Transient(err)
}

func (k *Keys) setReason(ns, reason string, skipped, lacks bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if reason == "" {
		delete(k.reasons, ns)
	} else {
		k.reasons[ns] = reason
	}
	k.skipped[ns] = skipped
	k.lacks[ns] = lacks
}

// Skipped returns why ns is skipped ("" if it is consumed).
func (k *Keys) Skipped(ns string) string {
	reason, _ := k.Skip(ns)
	return reason
}

// Skip returns why ns is skipped ("" if it is consumed), and whether for
// want of keys: the service lacks them as configured (§A.4, §E.2.6: a
// query of it is 404, as of a namespace the service doesn't follow), rather
// than failing to fetch them for now (503 behind until it can, §12.1).
func (k *Keys) Skip(ns string) (reason string, lacksKeys bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.skipped[ns] {
		return "", false
	}
	return k.reasons[ns], k.lacks[ns]
}

// Status reports nss (sorted).
func (k *Keys) Status(nss []string) []Status {
	sort.Strings(nss)
	k.mu.Lock()
	defer k.mu.Unlock()
	out := make([]Status, 0, len(nss))
	for _, ns := range nss {
		in := k.info[ns]
		out = append(out, Status{NS: ns, Level: in.Level, Epoch: in.Epoch, Sealed: in.Protected(), Skipped: k.skipped[ns], Reason: k.reasons[ns]})
	}
	return out
}

// FetchDoc fetches the document at revision id like follow.FetchDoc (the
// client decrypts a sealed namespace), and folds it for an e2e namespace
// with the keyring recipient key: revisions flagged by the fold (§E.3.2)
// are logged by the caller through flagged and left out. It returns
// ErrSkip for the keyring, for an e2e namespace the service can't read,
// and for a revision of a sealed namespace sealed under an epoch the
// service gets no key for while it has the current one's. The document's Kid names the epoch the revision is served under
// (EpochOf): at E2 the kid of the sealed document fetched, at E3 that of
// the sealed op it comes from (client.E2EDoc.Kid).
func (k *Keys) FetchDoc(ctx context.Context, ns, name, id string, flagged func(client.Flag)) (*client.Doc, error) {
	in, err := k.Info(ctx, ns)
	if err != nil {
		return nil, err
	}
	if in.Level != LevelE2E {
		d, err := follow.FetchDoc(ctx, k.c, ns, name, id)
		if err != nil && in.Protected() && follow.LacksKey(ctx, err) {
			// A revision sealed under an epoch the service's grant gets
			// no key for (§E.2.3), as an earlier one after a rotation
			// with authentication disabled: while the current epoch's
			// key is had, it is content the service can't read, and
			// left out, rather than retried for ever (§A.4, §E.2.6).
			// Without that key the namespace is skipped (Check,
			// Recheck), so the failure is returned.
			if _, kerr := k.EpochKey(ctx, ns, in.Epoch); kerr == nil {
				return nil, fmt.Errorf("%w: %s/%s@%s is sealed under an epoch the service gets no key for: %w", ErrSkip, ns, name, id, err)
			}
		}
		return d, err
	}
	if name == client.KeyringName || k.e2e == nil {
		return nil, ErrSkip
	}
	d, err := k.e2e.DocE2E(ctx, ns, name, id)
	if client.IsPruned(err) {
		var h *client.Head
		h, d, err = k.e2e.LoadE2E(ctx, ns, name)
		if err == nil && h.State != client.Live {
			return nil, fmt.Errorf("%w (%s/%s is %s)", follow.ErrNotLive, ns, name, h.State)
		}
	}
	if err != nil {
		return nil, err
	}
	if d.Plain {
		// Served in the clear from an e2e namespace: not sealed content.
		return nil, ErrSkip
	}
	if flagged != nil {
		for _, f := range d.Flagged {
			flagged(f)
		}
	}
	// The kid of the sealed op the document comes from: the epoch views
	// derived from it are sealed under (§E.2.6).
	return &client.Doc{ID: d.ID, Value: d.Value, Kid: d.Kid()}, nil
}
