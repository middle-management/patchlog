// Package s3blobs keeps blob bytes in an S3 bucket (core.BlobStore, §7.8):
// the store for several instances sharing a database, on any backend
// (SQLite and Postgres), without a shared volume.
//
//	s3://<bucket>/<prefix>?region=…&endpoint=…&path-style=…
//
// Each name the engine stores is an object under the prefix. Objects are
// written once and never rewritten, so S3's read-after-write consistency
// is all the engine needs: a committed row names a complete object (Put
// returns once it is stored), and a listing finds every object stored
// before it began (the orphan sweep). Reads open the whole object and
// stream it; a seek elsewhere (an HTTP range) re-reads from there with a
// ranged GET.
//
// The package doesn't depend on the engine: it satisfies core.BlobStore
// through standard library types. It speaks S3's REST API itself
// (client.go), signing with the AWS SDK's SigV4 signer, and finds
// credentials as the AWS SDKs do (creds.go).
package s3blobs

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// IsURL reports whether a blob store URL names an S3 bucket.
func IsURL(s string) bool { return strings.HasPrefix(s, "s3://") }

// Store is a bucket, or a prefix of one.
type Store struct {
	Bucket string
	Prefix string // "" or ending in "/"
	c      *client
}

// Open connects to the bucket an s3:// URL names:
//
//	s3://patchlog-blobs/prod?region=eu-west-1
//	s3://blobs?region=us-east-1&endpoint=http://localhost:8333   (SeaweedFS)
//
// The region defaults to $AWS_REGION, else $AWS_DEFAULT_REGION, else (with
// an endpoint only) us-east-1. Credentials come from the AWS chain
// (creds.go: environment, web identity, shared files, container or
// instance role). endpoint is an S3-compatible service's URL; with one,
// requests address the bucket in the path (path-style=false turns that
// off), as they do for a bucket whose name has a dot (which a TLS
// certificate for *.s3.amazonaws.com doesn't cover).
func Open(_ context.Context, rawurl string) (*Store, error) {
	u, err := url.Parse(rawurl)
	if err != nil || u.Scheme != "s3" || u.Host == "" {
		return nil, fmt.Errorf("s3blobs: an S3 URL is s3://<bucket>/<prefix>?region=…&endpoint=…, got %q", rawurl)
	}
	q := u.Query()
	for k := range q {
		switch k {
		case "region", "endpoint", "path-style":
		default:
			return nil, fmt.Errorf("s3blobs: %q: unknown parameter %q", rawurl, k)
		}
	}
	region := q.Get("region")
	for _, env := range []string{"AWS_REGION", "AWS_DEFAULT_REGION"} {
		if region == "" {
			region = os.Getenv(env)
		}
	}
	endpoint := q.Get("endpoint")
	pathStyle := endpoint != "" || strings.Contains(u.Host, ".")
	if v := q.Get("path-style"); v != "" {
		if pathStyle, err = strconv.ParseBool(v); err != nil {
			return nil, fmt.Errorf("s3blobs: %q: path-style: %v", rawurl, err)
		}
	}
	switch {
	case endpoint != "" && region == "":
		region = "us-east-1"
	case endpoint == "" && region == "":
		return nil, fmt.Errorf("s3blobs: %q: no region: give region=… or set AWS_REGION", rawurl)
	case endpoint == "":
		endpoint = "https://s3." + region + "." + dnsSuffix(region)
	}
	ep, err := url.Parse(endpoint)
	if err != nil || (ep.Scheme != "http" && ep.Scheme != "https") || ep.Host == "" || strings.Trim(ep.Path, "/") != "" || ep.RawQuery != "" {
		return nil, fmt.Errorf("s3blobs: %q: endpoint: want http(s)://host[:port], got %q", rawurl, endpoint)
	}
	ep.Path = ""
	creds, err := defaultCredentials(region)
	if err != nil {
		return nil, fmt.Errorf("s3blobs: %w", err)
	}
	prefix := strings.Trim(u.Path, "/")
	if prefix != "" {
		prefix += "/"
	}
	return &Store{Bucket: u.Host, Prefix: prefix, c: newClient(ep, pathStyle, region, creds)}, nil
}

// String is the store's URL, without its parameters.
func (s *Store) String() string { return "s3://" + s.Bucket + "/" + s.Prefix }

// Sub is the store of a prefix under s's (tests give each its own).
func (s *Store) Sub(prefix string) *Store {
	c := *s
	c.Prefix += strings.Trim(prefix, "/") + "/"
	return &c
}

func (s *Store) key(name string) string { return s.Prefix + name }

// Put stores data under name.
func (s *Store) Put(ctx context.Context, name string, data []byte) error {
	if data == nil {
		data = []byte{}
	}
	resp, err := s.c.do(ctx, request{method: "PUT", bucket: s.Bucket, key: s.key(name), body: data})
	if err != nil {
		return fmt.Errorf("s3blobs: put %s: %w", name, err)
	}
	drain(resp)
	return nil
}

// Open opens name, reading from its start; a missing name is
// fs.ErrNotExist.
func (s *Store) Open(ctx context.Context, name string) (io.ReadSeekCloser, error) {
	resp, err := s.c.do(ctx, request{method: "GET", bucket: s.Bucket, key: s.key(name)})
	if err != nil {
		if notFound(err) {
			return nil, fmt.Errorf("s3blobs: %s: %w", name, fs.ErrNotExist)
		}
		return nil, fmt.Errorf("s3blobs: get %s: %w", name, err)
	}
	if resp.ContentLength < 0 {
		resp.Body.Close()
		return nil, fmt.Errorf("s3blobs: get %s: no Content-Length", name)
	}
	return &object{ctx: ctx, s: s, name: name, size: resp.ContentLength, etag: resp.Header.Get("ETag"), body: resp.Body}, nil
}

// Remove deletes name; S3 answers a missing one as deleted.
func (s *Store) Remove(ctx context.Context, name string) error {
	resp, err := s.c.do(ctx, request{method: "DELETE", bucket: s.Bucket, key: s.key(name)})
	if err != nil {
		if notFound(err) {
			return nil
		}
		return fmt.Errorf("s3blobs: delete %s: %w", name, err)
	}
	drain(resp)
	return nil
}

// List lists the objects under the prefix.
func (s *Store) List(ctx context.Context, fn func(name string, size int64, modified time.Time) error) error {
	token := ""
	for {
		q := url.Values{"list-type": {"2"}, "prefix": {s.Prefix}}
		if token != "" {
			q.Set("continuation-token", token)
		}
		resp, err := s.c.do(ctx, request{method: "GET", bucket: s.Bucket, query: q})
		if err != nil {
			return fmt.Errorf("s3blobs: list %s: %w", s, err)
		}
		var page listPage
		err = xml.NewDecoder(resp.Body).Decode(&page)
		drain(resp)
		if err != nil {
			return fmt.Errorf("s3blobs: list %s: %w", s, err)
		}
		for _, o := range page.Contents {
			name := strings.TrimPrefix(o.Key, s.Prefix)
			if name == "" {
				continue
			}
			if err := fn(name, o.Size, o.LastModified); err != nil {
				return err
			}
		}
		if !page.IsTruncated {
			return nil
		}
		if page.NextContinuationToken == "" {
			return fmt.Errorf("s3blobs: list %s: a truncated page without a continuation token", s)
		}
		token = page.NextContinuationToken
	}
}

// CreateBucket creates the bucket unless it exists: for development and
// tests (deployments create theirs with its policies).
func (s *Store) CreateBucket(ctx context.Context) error {
	if resp, err := s.c.do(ctx, request{method: "HEAD", bucket: s.Bucket}); err == nil {
		drain(resp)
		return nil
	}
	r := request{method: "PUT", bucket: s.Bucket}
	if s.c.region != "us-east-1" {
		r.body = []byte(`<CreateBucketConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><LocationConstraint>` +
			s.c.region + `</LocationConstraint></CreateBucketConfiguration>`)
	}
	resp, err := s.c.do(ctx, r)
	if err != nil {
		if errorCode(err) == "BucketAlreadyOwnedByYou" {
			return nil
		}
		return fmt.Errorf("s3blobs: create bucket %s: %w", s.Bucket, err)
	}
	drain(resp)
	return nil
}

// object reads a stored object: the body of the GET that opened it while
// reads follow on, else a ranged GET from where a seek moved to.
type object struct {
	ctx     context.Context
	s       *Store
	name    string
	size    int64
	etag    string
	off     int64         // where the next Read reads
	body    io.ReadCloser // nil: none open
	bodyOff int64         // where body reads
}

func (o *object) Read(p []byte) (int, error) {
	if o.off >= o.size {
		return 0, io.EOF
	}
	if o.body != nil && o.bodyOff != o.off {
		o.body.Close()
		o.body = nil
	}
	if o.body == nil {
		h := http.Header{"Range": {"bytes=" + strconv.FormatInt(o.off, 10) + "-"}}
		if o.etag != "" {
			h.Set("If-Match", o.etag)
		}
		resp, err := o.s.c.do(o.ctx, request{method: "GET", bucket: o.s.Bucket, key: o.s.key(o.name), header: h})
		if err != nil {
			if notFound(err) {
				return 0, fmt.Errorf("s3blobs: %s: %w", o.name, fs.ErrNotExist)
			}
			return 0, fmt.Errorf("s3blobs: get %s: %w", o.name, err)
		}
		o.body, o.bodyOff = resp.Body, o.off
	}
	n, err := o.body.Read(p)
	o.off += int64(n)
	o.bodyOff += int64(n)
	if err == io.EOF && o.off < o.size {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

func (o *object) Seek(offset int64, whence int) (int64, error) {
	switch whence {
	case io.SeekStart:
	case io.SeekCurrent:
		offset += o.off
	case io.SeekEnd:
		offset += o.size
	default:
		return 0, errors.New("s3blobs: seek: invalid whence")
	}
	if offset < 0 {
		return 0, errors.New("s3blobs: seek: negative position")
	}
	o.off = offset
	return offset, nil
}

func (o *object) Close() error {
	if o.body == nil {
		return nil
	}
	err := o.body.Close()
	o.body = nil
	return err
}
