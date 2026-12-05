// Package grant implements capability grants (Addendum C): a chain of
// Ed25519-signed JSON blocks, key scopes, roles and verification.
//
// Grants are Biscuit v3 tokens (§C.8): the authority block carries the
// root block and each appended block one narrowing block, every block
// holding exactly one fact grant_block("<canonical JSON>"). Biscuit's
// Datalog is not evaluated; the JSON blocks are checked as §C.2 says. The
// wire format and signatures are in biscuit.go.
//
// The bearer form is Biscuit's URL-safe base64 (padded, accepted with or
// without padding and with or without the "biscuit:" prefix). The
// non-bearer stored form (§C.3, §C.8) is the authority block's protobuf
// SignedBlock alone, so its signature can be checked but it is not a
// token; rows stored before v0.73 hold the whole chain without proof.
package grant

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/middle-management/patchlog/internal/ids"
	"github.com/middle-management/patchlog/internal/jsonv"
	"github.com/middle-management/patchlog/internal/lru"
	"github.com/middle-management/patchlog/internal/rules"
	"github.com/middle-management/patchlog/internal/seal"
	"github.com/middle-management/patchlog/internal/sig"
)

// Verbs are the actions a grant may carry (§C.1). "*" is valid only in a
// key's can.
var Verbs = []string{"read", "create", "append", "restore", "delete", "purge", "config", "branch", "purge-ns", "prune"}

var verbSet = func() map[string]bool {
	m := map[string]bool{}
	for _, v := range Verbs {
		m[v] = true
	}
	return m
}()

// IsVerb reports whether s is a grant verb (not "*").
func IsVerb(s string) bool { return verbSet[s] }

// maxBlocks bounds the chain length independently of the size limit.
const maxBlocks = 64

// b64 encodes keys and seeds (namespace documents, CLI).
var b64 = base64.RawURLEncoding.Strict()

// tokenPrefix is the optional text prefix of a Biscuit token.
const tokenPrefix = "biscuit:"

// ErrTooLarge reports a token over the grant size limit (§6.6). Decode
// returns it as a *TooLargeError, which carries the sizes.
var ErrTooLarge = errors.New("grant exceeds size limit")

// TooLargeError is ErrTooLarge with the sizes a limit refusal reports
// (§6.6): Size the token's decoded bytes, a lower bound when Decode
// stopped before decoding it, and Max the limit.
type TooLargeError struct{ Size, Max int }

func (e *TooLargeError) Error() string        { return ErrTooLarge.Error() }
func (e *TooLargeError) Is(target error) bool { return target == ErrTooLarge }

// ErrTooManyRules reports a token whose blocks carry more rule forms than
// rulesPerGrant allows (§C.8, §12.2). DecodeLimited returns it as a
// *TooManyRulesError, which carries the counts.
var ErrTooManyRules = errors.New("grant carries too many rules")

// TooManyRulesError is ErrTooManyRules with what a limit refusal reports
// (§6.6): Count the rule forms of the token's blocks, Max the limit.
type TooManyRulesError struct{ Count, Max int }

func (e *TooManyRulesError) Error() string        { return ErrTooManyRules.Error() }
func (e *TooManyRulesError) Is(target error) bool { return target == ErrTooManyRules }

// Limits are a deployment's bounds on a bearer token, both deployment only
// (§12.2), which DecodeLimited checks before anything is verified, as
// request-shape errors (§C.8): Size bounds its decoded bytes (grantSize),
// Rules the rule forms of its blocks (rulesPerGrant). Each is ignored when
// <= 0.
//
// Aud is the canonical origin of the deployment the bearer is presented
// to, as its GET / gives it (§7, §C.1): a root block whose aud isn't
// exactly it is invalid (401), checked with the block forms, before
// rulesPerGrant (§C.2 item 1). "" checks only that aud is there, as for a
// tool reading its own grant.
//
// AcceptMissingAud accepts a root block without aud, as minted before
// v0.93, for a deployment's transition (§C.1 Grants from before aud,
// v0.94), whose other conditions the verifier checks (the key in force at
// the upgrade with a maxTtl, the exp): an aud that is there must still be
// Aud. Any string is an aud, one that isn't a canonical origin (an empty
// one included) naming another deployment (§C.1).
type Limits struct {
	Size, Rules      int
	Aud              string
	AcceptMissingAud bool
}

// AuthError is an authentication (401) or authorisation (403) failure.
type AuthError struct {
	Status int
	Msg    string
}

func (e *AuthError) Error() string { return fmt.Sprintf("%d: %s", e.Status, e.Msg) }

func unauth(format string, a ...any) error {
	return &AuthError{Status: 401, Msg: fmt.Sprintf(format, a...)}
}

func forbid(format string, a ...any) error {
	return &AuthError{Status: 403, Msg: fmt.Sprintf(format, a...)}
}

// Block is one parsed block. Raw is the block object exactly as signed.
type Block struct {
	// Aud is the root block's aud (§C.1), the canonical origin of the
	// deployment the grant is for; "" in a narrowing block, and in a root
	// block stored before v0.93, which verifiers still read (§C.3.1).
	// HasAud reports whether the root block carries it: any string is an
	// aud, the empty one naming another deployment, as does any string
	// that isn't a canonical origin (§C.1, v0.94).
	Aud                     string
	HasAud                  bool
	Kid, Sub, Via           string
	Groups, Roles, NS, Can  []string
	Attrs                   map[string]any
	Nbf, Exp                *time.Time
	Rules                   []any
	HasRoles, HasCan, HasNS bool
	// Enc is the root block's recipient key for wrapped key responses
	// (§E.2.3): an X-Wing key, { "kty": "AKP", "alg": "MLKEM768-X25519",
	// "pub" }, checked for form only (FIPS 203's check is /keys'). Nil if
	// absent.
	// Narrowing blocks cannot carry or change it.
	Enc *seal.PublicKey
	// Signers are the root block's signer keys (§C.3.1), nil if absent.
	// Narrowing blocks cannot carry them (401).
	Signers []sig.Signer
	Raw     map[string]any
}

// Grant is a decoded chain of blocks.
type Grant struct {
	Blocks []Block

	c       *container
	symbols []string           // the token's own symbol table, for appending
	proof   ed25519.PrivateKey // the next secret; nil when sealed or stored

	// size is the bearer's decoded length in bytes (Decode), 0 otherwise.
	size int

	// chainKey is the root key the signature chain last verified under
	// (verifyChain): the chain doesn't change, so a grant decoded once
	// and verified again (core keeps them by token) isn't re-checked.
	chainKey atomic.Pointer[ed25519.PublicKey]
}

// verifyChain checks the signature chain under the root key, once per key.
func (g *Grant) verifyChain(root ed25519.PublicKey) error {
	if k := g.chainKey.Load(); k != nil && bytes.Equal(*k, root) {
		return nil
	}
	if err := g.c.verify(root); err != nil {
		return err
	}
	k := ed25519.PublicKey(bytes.Clone(root))
	g.chainKey.Store(&k)
	return nil
}

// SignedBy reports whether g's signature chain verifies under root key
// pub, whatever its blocks say: which of two keys sharing its root kid
// signed it, such as a deployment's operator key and a namespace's
// (§C.4), which a verifier holding both tells apart only so.
func (g *Grant) SignedBy(pub ed25519.PublicKey) bool {
	return len(pub) == ed25519.PublicKeySize && g.c != nil && g.verifyChain(pub) == nil
}

// ChainVerified reports whether the signature chain has verified under
// some root key (Verify), as opposed to only having decoded.
func (g *Grant) ChainVerified() bool { return g.chainKey.Load() != nil }

// ID is the grant id of §C.3: trunc160(sha256(canonical(root block))).
func (g *Grant) ID() ids.ID { return ids.Of(jsonv.Canonical(g.Blocks[0].Raw)) }

// RevocationIDs returns the revocation id of every block, in order (§C.4,
// §C.8): the root block's is its grant id (ID), so revoking it revokes
// every token minted with that root block, however re-serialised or
// re-minted; a narrowing block's is text(trunc160(sha256(its Biscuit
// signature))).
func (g *Grant) RevocationIDs() []string {
	out := make([]string, len(g.c.blocks))
	for i, sb := range g.c.blocks {
		out[i] = ids.Of(sb.sig).String()
	}
	out[0] = g.ID().String()
	return out
}

// rootSigID is the text id of the root block's signature, its revocation
// id before v0.71, which Verify still honours in revoked lists (§C.4).
func (g *Grant) rootSigID() string { return ids.Of(g.c.blocks[0].sig).String() }

// Stored is the non-bearer form (§C.3, §C.8): the authority block's
// SignedBlock (its block data, next key and signature), without the other
// blocks or the token's proof. Its signature can still be checked under
// the root key, but it is no longer a token. ParseStored reads it back.
func (g *Grant) Stored() []byte { return g.c.blocks[0].encode() }

// SignedBlocks are the token's protobuf SignedBlock messages in order,
// authority first. A grant parsed from its stored form has the authority
// block alone, which GET /ns/{ns}/grants/{gid} serves (§C.3.1).
func (g *Grant) SignedBlocks() [][]byte {
	out := make([][]byte, len(g.c.blocks))
	for i, sb := range g.c.blocks {
		out[i] = sb.encode()
	}
	return out
}

// Encode returns the bearer token, Biscuit URL-safe base64 without the
// "biscuit:" prefix. It panics on a grant parsed from its stored form,
// which cannot be turned back into a bearer.
func (g *Grant) Encode() string {
	if g.c.nextSecret == nil && g.c.finalSig == nil {
		panic("grant: Encode on a grant without proof")
	}
	return base64.URLEncoding.EncodeToString(g.c.encode())
}

// HasProof reports whether the grant can be narrowed: it carries the next
// secret (a bearer token that isn't sealed).
func (g *Grant) HasProof() bool { return g.proof != nil }

// Sealed reports whether the grant is a sealed token (§C.8).
func (g *Grant) Sealed() bool { return g.c.finalSig != nil }

// normalizeInput converts a caller-built block to the value model and back
// through canonical JSON, so it is exactly what a verifier will parse.
func normalizeInput(m map[string]any) (v map[string]any, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("grant: invalid block value: %v", r)
		}
	}()
	pv, err := jsonv.Parse(jsonv.Canonical(jsonv.FromGo(m)))
	if err != nil {
		return nil, err
	}
	obj, ok := pv.(map[string]any)
	if !ok {
		return nil, errors.New("grant: block must be an object")
	}
	return obj, nil
}

// GenerateKey returns a fresh Ed25519 key pair, the public key as b64url.
func GenerateKey() (pubB64 string, priv ed25519.PrivateKey) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	return b64.EncodeToString(pub), priv
}

// ParsePrivateKey parses a b64url-encoded 32-byte Ed25519 seed.
func ParsePrivateKey(s string) (ed25519.PrivateKey, error) {
	seed, err := b64.DecodeString(s)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("grant: private key must be a b64url 32-byte ed25519 seed")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// ParseSeed parses a grant signing key as key files hold it, after
// trimming surrounding white space: a private JWK, OKP Ed25519 with its
// seed in d (RFC 8037), the form TOOLS §11 names for private key files
// (patchlog bundle keygen --alg Ed25519 writes it); or a 32-byte Ed25519
// seed written as hex (64 digits) or base64url.
func ParseSeed(s string) (ed25519.PrivateKey, error) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "{") {
		k, err := sig.ParsePrivateJWK([]byte(s))
		if err != nil {
			return nil, fmt.Errorf("grant: a key file's JWK: %w", err)
		}
		priv, ok := k.(ed25519.PrivateKey)
		if !ok {
			return nil, errors.New("grant: a grant signing key is Ed25519 (§C.8, §12.10): an OKP JWK with d")
		}
		return priv, nil
	}
	if len(s) == 2*ed25519.SeedSize {
		if seed, err := hex.DecodeString(s); err == nil {
			return ed25519.NewKeyFromSeed(seed), nil
		}
	}
	if seed, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "=")); err == nil && len(seed) == ed25519.SeedSize {
		return ed25519.NewKeyFromSeed(seed), nil
	}
	return nil, errors.New("grant: a key must be an Ed25519 private JWK (OKP, d), or a 32-byte ed25519 seed in hex or base64url")
}

// EncodePrivateKey is the inverse of ParsePrivateKey.
func EncodePrivateKey(k ed25519.PrivateKey) string { return b64.EncodeToString(k.Seed()) }

// Mint signs a root block with the key's private half, as the authority
// block of a new Biscuit. A fresh key pair is generated for the next
// block; its private half is the grant's proof.
func Mint(root map[string]any, signer ed25519.PrivateKey) (*Grant, error) {
	if len(signer) != ed25519.PrivateKeySize {
		return nil, errors.New("grant: invalid signer key")
	}
	raw, err := normalizeInput(root)
	if err != nil {
		return nil, err
	}
	blk, err := parseBlock(raw, true, true)
	if err != nil {
		return nil, err
	}
	if !sig.CanonicalOrigin(blk.Aud) {
		return nil, fmt.Errorf("aud %q is not a canonical origin: the deployment's origin exactly as its GET / gives it (§C.1)", blk.Aud)
	}
	data, symbols := encodeBlockData(string(jsonv.Canonical(raw)), nil)
	sb, next := newBlock(signer, data, nil)
	return &Grant{Blocks: []Block{blk}, symbols: symbols, proof: next,
		c: &container{blocks: []signedBlock{sb}, nextSecret: next.Seed()}}, nil
}

// MintUnvalidated signs root like Mint without checking it is a valid
// root block, so tests can build the grants a deployment must refuse, such
// as one without aud, as minted before v0.93 (§C.1). Anyone holding a key
// can do this; decoding and verification are what refuse it.
func MintUnvalidated(root map[string]any, signer ed25519.PrivateKey) (*Grant, error) {
	if len(signer) != ed25519.PrivateKeySize {
		return nil, errors.New("grant: invalid signer key")
	}
	raw, err := normalizeInput(root)
	if err != nil {
		return nil, err
	}
	data, symbols := encodeBlockData(string(jsonv.Canonical(raw)), nil)
	sb, next := newBlock(signer, data, nil)
	return &Grant{Blocks: []Block{{Raw: raw}}, symbols: symbols, proof: next,
		c: &container{blocks: []signedBlock{sb}, nextSecret: next.Seed()}}, nil
}

// Narrow appends a narrowing block and returns the new grant. The receiver
// is unchanged. It needs the proof, so a sealed or stored grant can't be
// narrowed.
func (g *Grant) Narrow(block map[string]any) (*Grant, error) {
	if g.proof == nil {
		if g.Sealed() {
			return nil, errors.New("grant: the grant is sealed")
		}
		return nil, errors.New("grant: cannot narrow a grant without proof")
	}
	if len(g.Blocks) >= maxBlocks {
		return nil, errors.New("grant: too many blocks")
	}
	raw, err := normalizeInput(block)
	if err != nil {
		return nil, err
	}
	blk, err := parseBlock(raw, false, false)
	if err != nil {
		return nil, err
	}
	return g.appendBlock(raw, blk), nil
}

// NarrowUnvalidated appends block like Narrow without checking it is a
// valid narrowing block, so tests can build the grants a verifier must
// refuse (a narrowing block with signers, §C.3.1). Anyone holding a grant's
// proof can do this; verification is what refuses it.
func (g *Grant) NarrowUnvalidated(block map[string]any) (*Grant, error) {
	if g.proof == nil {
		return nil, errors.New("grant: cannot narrow a grant without proof")
	}
	raw, err := normalizeInput(block)
	if err != nil {
		return nil, err
	}
	return g.appendBlock(raw, Block{Raw: raw}), nil
}

func (g *Grant) appendBlock(raw map[string]any, blk Block) *Grant {
	data, added := encodeBlockData(string(jsonv.Canonical(raw)), g.symbols)
	prev := g.c.blocks[len(g.c.blocks)-1]
	sb, next := newBlock(g.proof, data, prev.sig)
	return &Grant{
		Blocks:  append(append([]Block(nil), g.Blocks...), blk),
		symbols: append(append([]string(nil), g.symbols...), added...),
		proof:   next,
		c: &container{blocks: append(append([]signedBlock(nil), g.c.blocks...), sb),
			nextSecret: next.Seed()},
	}
}

// Seal returns the grant as a sealed token (§C.8): the proof becomes a
// final signature, so nobody can narrow it further. The receiver is
// unchanged.
func (g *Grant) Seal() (*Grant, error) {
	if g.proof == nil {
		return nil, errors.New("grant: only an unsealed bearer grant can be sealed")
	}
	last := g.c.blocks[len(g.c.blocks)-1]
	sig := ed25519.Sign(g.proof, last.sealPayload())
	return &Grant{Blocks: g.Blocks, symbols: g.symbols,
		c: &container{blocks: g.c.blocks, finalSig: sig}}, nil
}

// Decode parses a bearer token: Biscuit URL-safe base64, with or without
// padding and the "biscuit:" prefix. It checks the structure and the JSON
// blocks, and compiles every block's rules, but checks no signature:
// Verify checks the chain, after the namespace check of §C.2 (whose 403
// comes first). maxSize bounds the decoded bytes and is ignored when <= 0.
// Errors are ErrTooLarge or *AuthError with status 401.
func Decode(token string, maxSize int) (*Grant, error) {
	return DecodeLimited(token, Limits{Size: maxSize})
}

// DecodeLimited is Decode under both of a deployment's bounds on a bearer
// (§C.8), in this order: grantSize before the token is decoded
// (ErrTooLarge); a token that can't be decoded, or whose blocks break §C.1
// or §C.8 (401); rulesPerGrant over its blocks' rule forms, those nested
// in all, any, not, if and then included, the key scope's not (§12.2,
// ErrTooManyRules); and last, a rule that doesn't compile (§6.4.2, §6.6:
// the grant is invalid, 401), so an oversized grant isn't compiled.
func DecodeLimited(token string, lim Limits) (*Grant, error) {
	maxSize := lim.Size
	token = strings.TrimPrefix(token, tokenPrefix)
	if maxSize > 0 && len(token) > base64.URLEncoding.EncodedLen(maxSize) {
		n := base64.RawURLEncoding.DecodedLen(len(strings.TrimRight(token, "=")))
		return nil, &TooLargeError{Size: max(n, maxSize+1), Max: maxSize}
	}
	var data []byte
	var err error
	if strings.HasSuffix(token, "=") || len(token)%4 == 0 {
		data, err = base64.URLEncoding.Strict().DecodeString(token)
	} else {
		data, err = base64.RawURLEncoding.Strict().DecodeString(token)
	}
	if err != nil || len(data) == 0 {
		return nil, unauth("grant is not a Biscuit token in URL-safe base64")
	}
	if maxSize > 0 && len(data) > maxSize {
		return nil, &TooLargeError{Size: len(data), Max: maxSize}
	}
	g, err := decode(data, true, !lim.AcceptMissingAud)
	if err != nil {
		return nil, err
	}
	// The deployment's own: a grant for another is no usable grant here,
	// whoever signed it (§C.1, §C.2 item 1), checked with the forms. One
	// without aud got here only under AcceptMissingAud.
	if lim.Aud != "" && g.Blocks[0].HasAud && g.Blocks[0].Aud != lim.Aud {
		return nil, unauth("the grant is for another deployment: its aud is %q, this deployment's origin %q (§C.1)", g.Blocks[0].Aud, lim.Aud)
	}
	g.size = len(data)
	if n := g.ruleForms(); lim.Rules > 0 && n > lim.Rules {
		return nil, &TooManyRulesError{Count: n, Max: lim.Rules}
	}
	if err := g.compileRules(); err != nil {
		return nil, err
	}
	return g, nil
}

// ruleForms counts the rule forms of g's blocks as rulesPerGrant does
// (§12.2, rules.CountForms): every form, those nested in all, any, not,
// if and then included.
func (g *Grant) ruleForms() int {
	n := 0
	for _, b := range g.Blocks {
		n += rules.CountForms(b.Rules)
	}
	return n
}

// compileRules compiles every rule of g's blocks as written now
// (rules.CompileStrict, §6.4.2): a grant that carries one that doesn't
// compile, such as one of an unknown form, with a pattern RE2 doesn't
// accept (§6.6), or with a schema fragment that breaks §6.4.2's rules for
// fragments, is invalid (401), on every request that doesn't ignore it,
// not only those that evaluate it.
func (g *Grant) compileRules() error {
	for i, b := range g.Blocks {
		for j, r := range b.Rules {
			if _, err := compileRule(r); err != nil {
				return unauth("block %d: rules/%d: %v", i, j, err)
			}
		}
	}
	return nil
}

// ruleCache keeps compiled rules by their canonical form, so grants
// re-minted with the same rules, as issuers do every few minutes, don't
// compile them again: compiling a rule's schema costs more than decoding
// the token. It is bounded, since tokens are decoded before they verify.
var ruleCache struct {
	mu sync.Mutex
	c  lru.Cache[string, *rules.Rule]
}

func compileRule(v any) (*rules.Rule, error) {
	k := string(jsonv.Canonical(v))
	ruleCache.mu.Lock()
	r, ok := ruleCache.c.Get(k)
	ruleCache.mu.Unlock()
	if ok {
		return r, nil
	}
	r, err := rules.CompileStrict(v)
	if err != nil {
		return nil, err
	}
	ruleCache.mu.Lock()
	if ruleCache.c.MaxEntries == 0 {
		ruleCache.c.MaxEntries, ruleCache.c.MaxBytes = 4096, 4<<20
	}
	ruleCache.c.Put(k, r, len(k))
	ruleCache.mu.Unlock()
	return r, nil
}

// Size is a decoded bearer's length in bytes, as grantSize bounds it
// (§6.6); 0 for a grant that wasn't decoded from a bearer.
func (g *Grant) Size() int { return g.size }

// ParseStoredBlock parses the stored form (§C.3, §C.8, Stored): one
// authority SignedBlock, whose structure and grant_block it checks. Its
// signature needs the root key (SignedBy, Verify). The result has the
// root block only, and no proof.
func ParseStoredBlock(data []byte) (*Grant, error) {
	sb, err := parseSignedBlock(data)
	if err != nil {
		return nil, unauth("malformed stored grant: %v", err)
	}
	return decodeContainer(&container{blocks: []signedBlock{sb}})
}

// ParseStored parses a stored grant: the authority SignedBlock of
// ParseStoredBlock, or a row stored before v0.73, the whole chain as a
// Biscuit without proof, of which it keeps the authority block, as the
// stored form now has it (§C.8). The two can't be mistaken for each
// other: a SignedBlock's field 1 is its block data, a Biscuit's the
// integer rootKeyId. The result has the root block only, and no proof.
func ParseStored(data []byte) (*Grant, error) {
	if g, err := ParseStoredBlock(data); err == nil {
		return g, nil
	}
	c, err := parseContainer(data, false)
	if err != nil {
		return nil, unauth("malformed stored grant: %v", err)
	}
	c.blocks = c.blocks[:1]
	return decodeContainer(c)
}

// decode reads a token; needAud requires the root block's aud, as of a
// bearer's (§C.1) unless Limits.AcceptMissingAud.
func decode(data []byte, bearer, needAud bool) (*Grant, error) {
	c, err := parseContainer(data, bearer)
	if err != nil {
		return nil, unauth("malformed grant: %v", err)
	}
	return decodeContainerIn(c, bearer, needAud)
}

// decodeContainer reads the JSON blocks of a parsed stored container
// (§C.8): decodeContainerIn as stored.
func decodeContainer(c *container) (*Grant, error) { return decodeContainerIn(c, false, false) }

// decodeContainerIn reads the JSON blocks of a parsed container (§C.8). A
// bearer's grant_block strings are input, I-JSON without noncharacters
// (§3.1, jsonv.ParseInput), so one holding a noncharacter is invalid
// (401); a stored grant's are read as they were stored (jsonv.Parse).
// needAud requires a root block's aud.
func decodeContainerIn(c *container, bearer, needAud bool) (*Grant, error) {
	strs, symbols, err := c.blockStrings()
	if err != nil {
		return nil, unauth("malformed grant: %v", err)
	}
	parse := jsonv.Parse
	if bearer {
		parse = jsonv.ParseInput
	}
	g := &Grant{c: c, symbols: symbols}
	for i, s := range strs {
		v, err := parse([]byte(s))
		if err != nil {
			return nil, unauth("block %d is not I-JSON: %v", i, err)
		}
		if string(jsonv.Canonical(v)) != s {
			return nil, unauth("block %d is not in canonical form", i)
		}
		raw, ok := v.(map[string]any)
		if !ok {
			return nil, unauth("block %d must be an object", i)
		}
		// A bearer's root block carries aud (§C.1); a stored one may
		// predate v0.93, and verifiers don't check it (§C.3.1).
		blk, err := parseBlock(raw, i == 0, needAud)
		if err != nil {
			return nil, unauth("block %d: %v", i, err)
		}
		g.Blocks = append(g.Blocks, blk)
	}
	if c.nextSecret != nil {
		g.proof = ed25519.NewKeyFromSeed(c.nextSecret)
	}
	return g, nil
}

// NamesNS reports whether every block that carries ns names the namespace
// (§C.2, §7). "*" names every namespace; only operator grants may use it,
// which Verify checks once the key is known.
func (g *Grant) NamesNS(ns string) bool {
	for _, b := range g.Blocks {
		if b.HasNS && !contains(b.NS, ns) && !contains(b.NS, "*") {
			return false
		}
	}
	return true
}

// usesStar reports whether any block names "*" in ns.
func (g *Grant) usesStar() bool {
	for _, b := range g.Blocks {
		if contains(b.NS, "*") {
			return true
		}
	}
	return false
}

var rootFields = map[string]bool{"aud": true, "kid": true, "sub": true, "groups": true, "roles": true, "attrs": true, "ns": true, "can": true, "nbf": true, "exp": true, "rules": true, "enc": true, "signers": true}
var narrowFields = map[string]bool{"via": true, "ns": true, "can": true, "roles": true, "nbf": true, "exp": true, "rules": true}

// parseBlock reads one block; needAud requires a root block's aud, as of a
// bearer or a grant being minted (§C.1), where a stored one may lack it.
func parseBlock(raw map[string]any, root, needAud bool) (Block, error) {
	b := Block{Raw: raw}
	allowed := narrowFields
	if root {
		allowed = rootFields
	}
	for k := range raw {
		if !allowed[k] {
			if !root && rootFields[k] {
				return b, fmt.Errorf("a narrowing block must not contain %q", k)
			}
			return b, fmt.Errorf("unknown block field %q", k)
		}
	}
	var err error
	str := func(k string, required bool) (string, error) {
		v, ok := raw[k]
		if !ok {
			if required {
				return "", fmt.Errorf("%s is required", k)
			}
			return "", nil
		}
		s, ok := v.(string)
		if !ok || s == "" {
			return "", fmt.Errorf("%s must be a non-empty string", k)
		}
		return s, nil
	}
	if root {
		// Any string: one that isn't a canonical origin names another
		// deployment, refused by the comparison (§C.1, v0.94).
		if v, ok := raw["aud"]; ok {
			if b.Aud, ok = v.(string); !ok {
				return b, errors.New("aud must be a string")
			}
			b.HasAud = true
		} else if needAud {
			return b, errors.New("aud is required")
		}
		if b.Kid, err = str("kid", true); err != nil {
			return b, err
		}
		if b.Sub, err = str("sub", true); err != nil {
			return b, err
		}
		if b.Groups, _, err = strList(raw, "groups"); err != nil {
			return b, err
		}
		if b.Groups == nil {
			b.Groups = []string{}
		}
		b.Attrs = map[string]any{}
		if v, ok := raw["attrs"]; ok {
			m, ok := v.(map[string]any)
			if !ok {
				return b, errors.New("attrs must be an object")
			}
			b.Attrs = m
		}
		if v, ok := raw["enc"]; ok {
			_, isObj := v.(map[string]any)
			pub, err := seal.ParseRecipientJWK(v)
			if !isObj || err != nil {
				return b, errors.New(`enc must be an X-Wing key, a JWK of only { "kty": "AKP", "alg": "MLKEM768-X25519", "pub" } (§E.2.3)`)
			}
			b.Enc = pub
		}
		if v, ok := raw["signers"]; ok {
			ss, err := sig.ParseSigners(v)
			if err != nil {
				return b, err
			}
			b.Signers = ss
		}
	} else {
		if b.Via, err = str("via", false); err != nil {
			return b, err
		}
	}
	if b.Roles, b.HasRoles, err = strList(raw, "roles"); err != nil {
		return b, err
	}
	if b.NS, b.HasNS, err = strList(raw, "ns"); err != nil {
		return b, err
	}
	if root && !b.HasNS {
		return b, errors.New("ns is required")
	}
	// "*" only widens: a narrowing block, an operator grant's included,
	// may not name it (§C.1 Narrowing only restricts, v0.90).
	if !root && contains(b.NS, "*") {
		return b, errors.New(`a narrowing block must not name "*" in ns`)
	}
	if b.Can, b.HasCan, err = strList(raw, "can"); err != nil {
		return b, err
	}
	for _, c := range b.Can {
		if !verbSet[c] {
			return b, fmt.Errorf("unknown verb %q", c)
		}
	}
	if root && !b.HasCan && !b.HasRoles {
		return b, errors.New("a root block needs can or roles")
	}
	if b.Nbf, err = timeField(raw, "nbf"); err != nil {
		return b, err
	}
	if b.Exp, err = timeField(raw, "exp"); err != nil {
		return b, err
	}
	if root && b.Exp == nil {
		return b, errors.New("exp is required")
	}
	if b.Nbf != nil && b.Exp != nil && !b.Nbf.Before(*b.Exp) {
		return b, errors.New("nbf must be before exp")
	}
	if v, ok := raw["rules"]; ok {
		r, ok := v.([]any)
		if !ok {
			return b, errors.New("rules must be an array")
		}
		b.Rules = r
	}
	return b, nil
}

func strList(raw map[string]any, k string) ([]string, bool, error) {
	v, ok := raw[k]
	if !ok {
		return nil, false, nil
	}
	arr, ok := v.([]any)
	if !ok {
		return nil, false, fmt.Errorf("%s must be an array of strings", k)
	}
	out := make([]string, 0, len(arr))
	for _, e := range arr {
		s, ok := e.(string)
		if !ok || s == "" {
			return nil, false, fmt.Errorf("%s must be an array of non-empty strings", k)
		}
		out = append(out, s)
	}
	return out, true, nil
}

func timeField(raw map[string]any, k string) (*time.Time, error) {
	v, ok := raw[k]
	if !ok {
		return nil, nil
	}
	s, ok := v.(string)
	if !ok {
		return nil, fmt.Errorf("%s must be an RFC 3339 time", k)
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return nil, fmt.Errorf("%s must be an RFC 3339 time", k)
	}
	return &t, nil
}
