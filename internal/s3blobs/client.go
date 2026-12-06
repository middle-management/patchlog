package s3blobs

// The little of S3's REST API the store needs, over net/http: PutObject,
// GetObject (whole or a range), DeleteObject, ListObjectsV2, HeadBucket
// and CreateBucket. Requests are signed with Signature Version 4 by the
// AWS SDK's own signer (aws/signer/v4, in the SDK's core module), so
// nothing here does cryptography of its own; the SDK's generated S3 client
// and its configuration loader, which this replaces, made the binary some
// 11 MB larger.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
)

// emptySHA256 is the hash of an empty payload.
const emptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// attempts is how many times a request is sent before its failure is
// returned: transport errors, 5xx answers and throttling are retried.
// Every request the store sends is idempotent.
const attempts = 4

// client sends signed requests to one S3 endpoint.
type client struct {
	http      *http.Client
	endpoint  *url.URL // scheme://host[:port], without a path
	pathStyle bool     // bucket in the path, not the host name
	region    string
	creds     aws.CredentialsProvider
	signer    *v4.Signer
	now       func() time.Time
}

func newClient(endpoint *url.URL, pathStyle bool, region string, creds aws.CredentialsProvider) *client {
	return &client{
		http:      &http.Client{Transport: http.DefaultTransport},
		endpoint:  endpoint,
		pathStyle: pathStyle,
		region:    region,
		creds:     creds,
		signer:    v4.NewSigner(),
		now:       time.Now,
	}
}

// request is one S3 call, built afresh for each attempt.
type request struct {
	method string
	bucket string
	key    string // "" addresses the bucket
	query  url.Values
	header http.Header
	body   []byte
}

// build makes the unsigned HTTP request.
func (c *client) build(ctx context.Context, r request) (*http.Request, error) {
	u := *c.endpoint
	p := "/" + r.key
	if c.pathStyle {
		p = "/" + r.bucket
		if r.key != "" {
			p += "/" + r.key
		}
	} else {
		u.Host = r.bucket + "." + u.Host
	}
	u.Path, u.RawPath = p, escapePath(p)
	u.RawQuery = r.query.Encode()
	var body io.Reader
	if r.body != nil {
		body = bytes.NewReader(r.body)
	}
	req, err := http.NewRequestWithContext(ctx, r.method, u.String(), body)
	if err != nil {
		return nil, err
	}
	req.URL = &u
	for k, v := range r.header {
		req.Header[k] = v
	}
	return req, nil
}

// sign signs req, whose payload hashes to payloadHash, as S3 expects: the
// payload hash in X-Amz-Content-Sha256, the path escaped once (build).
func (c *client) sign(ctx context.Context, req *http.Request, payloadHash string) error {
	creds, err := c.creds.Retrieve(ctx)
	if err != nil {
		return fmt.Errorf("credentials: %w", err)
	}
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	return c.signer.SignHTTP(ctx, creds, req, payloadHash, "s3", c.region, c.now(), func(o *v4.SignerOptions) {
		o.DisableURIPathEscaping = true
	})
}

// do sends r, retrying what may succeed when sent again, and returns the
// response of a 2xx answer; any other answer is an *apiError.
func (c *client) do(ctx context.Context, r request) (*http.Response, error) {
	hash := emptySHA256
	if r.body != nil {
		sum := sha256.Sum256(r.body)
		hash = hex.EncodeToString(sum[:])
	}
	var last error
	for i := range attempts {
		if i > 0 {
			// Jittered exponential backoff: 50 ms, 100 ms, 200 ms, at most.
			d := time.Duration(rand.Int64N(int64(50*time.Millisecond) << (i - 1)))
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(d):
			}
		}
		req, err := c.build(ctx, r)
		if err != nil {
			return nil, err
		}
		if err := c.sign(ctx, req, hash); err != nil {
			return nil, err
		}
		resp, err := c.http.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return nil, err
			}
			last = err
			continue
		}
		if resp.StatusCode/100 == 2 {
			return resp, nil
		}
		ae := readError(resp)
		if !ae.retryable() {
			return nil, ae
		}
		last = ae
	}
	return nil, last
}

// apiError is an answer of S3 other than 2xx.
type apiError struct {
	Status  int
	Code    string // S3's error code, e.g. NoSuchKey; for a HEAD, the status text
	Message string
}

func (e *apiError) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("%d %s", e.Status, e.Code)
	}
	return fmt.Sprintf("%d %s: %s", e.Status, e.Code, e.Message)
}

func (e *apiError) retryable() bool {
	switch {
	case e.Status >= 500, e.Status == http.StatusTooManyRequests:
		return true
	}
	switch e.Code {
	case "SlowDown", "RequestTimeout", "RequestTimeTooSkewed", "InternalError":
		return true
	}
	return false
}

// readError reads and closes the body of a failed answer.
func readError(resp *http.Response) *apiError {
	defer resp.Body.Close()
	e := &apiError{Status: resp.StatusCode}
	var body struct {
		Code    string
		Message string
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if xml.Unmarshal(b, &body) == nil && body.Code != "" {
		e.Code, e.Message = body.Code, body.Message
		return e
	}
	e.Code = strings.ReplaceAll(http.StatusText(resp.StatusCode), " ", "")
	return e
}

// notFound reports whether err is S3 saying the key or bucket isn't there.
func notFound(err error) bool {
	var ae *apiError
	return errors.As(err, &ae) && ae.Status == http.StatusNotFound
}

// errorCode is S3's code for err, or "".
func errorCode(err error) string {
	var ae *apiError
	if errors.As(err, &ae) {
		return ae.Code
	}
	return ""
}

// escapePath escapes a path as S3 signs it: every byte but the unreserved
// characters of RFC 3986 and "/".
func escapePath(p string) string {
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		ch := p[i]
		switch {
		case 'A' <= ch && ch <= 'Z', 'a' <= ch && ch <= 'z', '0' <= ch && ch <= '9',
			ch == '-', ch == '_', ch == '.', ch == '~', ch == '/':
			b.WriteByte(ch)
		default:
			fmt.Fprintf(&b, "%%%02X", ch)
		}
	}
	return b.String()
}

// listPage is a page of ListObjectsV2.
type listPage struct {
	IsTruncated           bool
	NextContinuationToken string
	Contents              []struct {
		Key          string
		Size         int64
		LastModified time.Time
	}
}

// drain discards what is left of a body and closes it, so its connection
// is reused.
func drain(resp *http.Response) {
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
}
