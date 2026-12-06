package bundle

// Sealed bundles (§G.5.1.1): a bundle encrypted line by line to one or more
// X-Wing recipients, so it can be written and read as a stream. The format,
// its writer and its reader are internal/seal's (seal.BundleWriter,
// seal.OpenBundle), shared with the pruning archives of encrypted
// namespaces (§8.6); this file wraps them for bundle tools, reporting what
// fails a check as an *Error, and holds the key files.
//
//   - The writer seals only canonical lines, each followed by one 0x0A
//     (§G.4.1): it never seals a bundle a Reader would reject for its lines.
//   - The decrypted lines are an ordinary bundle, checked by Reader as
//     strictly as a plain one (§G.4.1); its digest (source.bundle) is the
//     plaintext bundle's (§G.5.1.1).
//
// Key files are JWKs: a recipient is an X-Wing key {"kty":"AKP",
// "alg":"MLKEM768-X25519","pub"}, an identity (private key) the same with
// "priv", its 32-byte seed (RFC 9964, §12.10).

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/middle-management/patchlog/internal/jsonv"
	"github.com/middle-management/patchlog/internal/seal"
)

// SealedMediaType is the media type of a sealed bundle (§G.5.1.1).
const SealedMediaType = seal.BundleMediaType

var b64 = base64.RawURLEncoding.Strict()

// ErrNotRecipient reports a sealed bundle that has no content key for the
// identity given (or none was given).
var ErrNotRecipient = seal.ErrNotRecipient

// sealedErr reports a sealed bundle's failed check (a *seal.BundleError)
// as the *Error of the bundle it holds.
func sealedErr(err error) error {
	var se *seal.BundleError
	if errors.As(err, &se) {
		return &Error{Line: se.Line, Msg: se.Msg}
	}
	return err
}

// --- keys ---------------------------------------------------------------

// Thumbprint is the RFC 7638 thumbprint of an X-Wing public key: base64url
// of the SHA-256 of canonical({alg, kty, pub}) (seal.Thumbprint).
func Thumbprint(pub *seal.PublicKey) string { return seal.Thumbprint(pub) }

// IdentityJWK is the private JWK of an X-Wing key: {kty, alg, pub, priv},
// priv its 32-byte seed (seal.RecipientPrivateJWK).
func IdentityJWK(priv *seal.PrivateKey) map[string]any { return seal.RecipientPrivateJWK(priv) }

// ParseIdentity parses a private X-Wing JWK (with "priv"), or the bare
// base64url seed. If it has "pub", it must match "priv".
func ParseIdentity(b []byte) (*seal.PrivateKey, error) {
	priv, err := seal.ParseRecipientPrivate(b)
	if err != nil {
		return nil, fmt.Errorf("bundle: identity: %w", err)
	}
	return priv, nil
}

// ParseRecipient parses a recipient's X-Wing JWK {kty, alg, pub}; a private
// JWK stands for its public key.
func ParseRecipient(b []byte) (*seal.PublicKey, error) {
	v, err := jsonv.Parse(bytes.TrimSpace(b))
	if err != nil {
		return nil, fmt.Errorf("bundle: key: %v", err)
	}
	if m, ok := v.(map[string]any); ok {
		if _, ok := m["priv"]; ok {
			priv, err := ParseIdentity(b)
			if err != nil {
				return nil, err
			}
			return priv.PublicKey(), nil
		}
	}
	pub, err := seal.ParseRecipientJWK(v)
	if err != nil {
		return nil, fmt.Errorf("bundle: key: %w", err)
	}
	return pub, nil
}

// LoadIdentity reads a private JWK file.
func LoadIdentity(path string) (*seal.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseIdentity(b)
}

// LoadRecipient reads a recipient JWK: inline JSON if s starts with "{",
// a file path otherwise.
func LoadRecipient(s string) (*seal.PublicKey, error) {
	b := []byte(s)
	if !strings.HasPrefix(strings.TrimSpace(s), "{") {
		var err error
		if b, err = os.ReadFile(s); err != nil {
			return nil, err
		}
	}
	return ParseRecipient(b)
}

// --- writing --------------------------------------------------------------

// SealedWriter seals a bundle written to it (the bytes a Writer produces,
// or any bundle file) line by line (§G.5.1.1), through seal.BundleWriter.
// Each line is sealed once the next one starts, so the last can be marked;
// Close seals it. Close must be called; it doesn't close the underlying
// writer. Like a Reader it takes only canonical lines, each followed by one
// 0x0A (§G.4.1), and it refuses a line that sealed would be longer than
// seal.MaxBundleLine, which OpenSealed and Unseal refuse.
type SealedWriter struct {
	// Pad pads each line's plaintext to its §E.2.2 bucket with spaces,
	// which readers remove (§G.5.1.1); set it before the first Write.
	Pad bool

	w *seal.BundleWriter
}

// NewSealedWriter writes the envelope line for recipients to w.
func NewSealedWriter(w io.Writer, recipients []*seal.PublicKey) (*SealedWriter, error) {
	if len(recipients) == 0 {
		return nil, errors.New("bundle: a sealed bundle needs at least one recipient")
	}
	sw, err := seal.NewBundleWriter(w, recipients)
	if err != nil {
		return nil, err
	}
	return &SealedWriter{w: sw}, nil
}

// Write takes bundle bytes.
func (s *SealedWriter) Write(p []byte) (int, error) {
	s.w.Pad = s.Pad
	n, err := s.w.Write(p)
	return n, sealedErr(err)
}

// Close seals the last line, marked last.
func (s *SealedWriter) Close() error {
	s.w.Pad = s.Pad
	return sealedErr(s.w.Close())
}

// --- reading ------------------------------------------------------------

// sealedReader reports the failed checks of seal's reader as *Error.
type sealedReader struct{ r io.Reader }

func (r sealedReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	if err != nil && err != io.EOF {
		err = sealedErr(err)
	}
	return n, err
}

// OpenSealed decrypts a sealed bundle with identity and returns the plain
// bundle it holds, checked line by line as it is read (§G.5.1.1).
func OpenSealed(r io.Reader, identity *seal.PrivateKey) (io.Reader, error) {
	pr, err := seal.OpenBundle(r, identity)
	if err != nil {
		return nil, sealedErr(err)
	}
	return sealedReader{pr}, nil
}

// Unseal returns r's plain bundle: r itself for a plain bundle, the
// decrypted lines for a sealed one (sealed reports which). A sealed bundle
// needs identity.
func Unseal(r io.Reader, identity *seal.PrivateKey) (plain io.Reader, sealed bool, err error) {
	br := bufio.NewReaderSize(r, 1<<16)
	// The first line decides; a plain bundle is passed through as is.
	first, err := br.ReadBytes('\n')
	if err != nil && err != io.EOF {
		return nil, false, err
	}
	// The envelope is followed by exactly one 0x0A, nothing else
	// (§G.5.1.1): only that is taken off.
	env, ok, err := seal.ParseBundleEnvelope(bytes.TrimSuffix(first, []byte("\n")))
	if err != nil {
		return nil, true, sealedErr(err)
	}
	if !ok {
		return io.MultiReader(bytes.NewReader(first), br), false, nil
	}
	pr, err := env.Open(br, identity)
	if err != nil {
		return nil, true, sealedErr(err)
	}
	return sealedReader{pr}, true, nil
}

// UnsealOpener wraps open so that sealed bundles are decrypted with
// identity; plain bundles pass through.
func UnsealOpener(open Opener, identity *seal.PrivateKey) Opener {
	return func() (io.ReadCloser, error) {
		rc, err := open()
		if err != nil {
			return nil, err
		}
		pr, _, err := Unseal(rc, identity)
		if err != nil {
			rc.Close()
			return nil, err
		}
		return struct {
			io.Reader
			io.Closer
		}{pr, rc}, nil
	}
}
