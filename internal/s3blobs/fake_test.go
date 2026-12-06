package s3blobs

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
)

// fakeS3 is an in-memory S3 for the calls the store makes, path-style. It
// checks each request's signature by signing what it received again, so
// what the client signs is what goes over the wire.
type fakeS3 struct {
	t   *testing.T
	srv *httptest.Server

	mu       sync.Mutex
	buckets  map[string]bool
	objects  map[string]fakeObject // bucket/key
	failNext int                   // answer this many requests 503 SlowDown
	answer   int                   // answer every request this status, if set
	requests int
	pageSize int
}

type fakeObject struct {
	data []byte
	etag string
	mod  time.Time
}

const (
	fakeKeyID  = "AKIDFAKE"
	fakeSecret = "fake-secret"
)

func newFakeS3(t *testing.T) *fakeS3 {
	f := &fakeS3{t: t, buckets: map[string]bool{}, objects: map[string]fakeObject{}, pageSize: 2}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

// store opens a store of bucket on the fake, with static credentials.
func (f *fakeS3) store(t *testing.T, bucket string) *Store {
	t.Helper()
	clearAWSEnv(t)
	t.Setenv("AWS_ACCESS_KEY_ID", fakeKeyID)
	t.Setenv("AWS_SECRET_ACCESS_KEY", fakeSecret)
	s, err := Open(context.Background(), "s3://"+bucket+"?region=eu-north-1&endpoint="+f.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func s3Error(w http.ResponseWriter, status int, code string) {
	w.WriteHeader(status)
	fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?><Error><Code>%s</Code><Message>fake</Message></Error>`, code)
}

func (f *fakeS3) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests++
	if err := f.checkSignature(r, body); err != nil {
		f.t.Errorf("%s %s: %v", r.Method, r.URL, err)
		s3Error(w, 403, "SignatureDoesNotMatch")
		return
	}
	if f.answer != 0 {
		s3Error(w, f.answer, "AccessDenied")
		return
	}
	if f.failNext > 0 {
		f.failNext--
		s3Error(w, 503, "SlowDown")
		return
	}
	bucket, key, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if key == "" {
		f.serveBucket(w, r, bucket, body)
		return
	}
	if !f.buckets[bucket] {
		s3Error(w, 404, "NoSuchBucket")
		return
	}
	id := bucket + "/" + key
	switch r.Method {
	case "PUT":
		sum := sha256.Sum256(body)
		f.objects[id] = fakeObject{data: body, etag: `"` + hex.EncodeToString(sum[:16]) + `"`, mod: time.Now()}
	case "GET":
		o, ok := f.objects[id]
		if !ok {
			s3Error(w, 404, "NoSuchKey")
			return
		}
		if m := r.Header.Get("If-Match"); m != "" && m != o.etag {
			s3Error(w, 412, "PreconditionFailed")
			return
		}
		data, status := o.data, 200
		if rg := r.Header.Get("Range"); rg != "" {
			from, err := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(rg, "bytes="), "-"))
			if err != nil || from >= len(o.data) {
				s3Error(w, 416, "InvalidRange")
				return
			}
			data, status = o.data[from:], 206
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", from, len(o.data)-1, len(o.data)))
		}
		w.Header().Set("ETag", o.etag)
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.WriteHeader(status)
		w.Write(data)
	case "DELETE":
		delete(f.objects, id)
		w.WriteHeader(204)
	default:
		s3Error(w, 405, "MethodNotAllowed")
	}
}

func (f *fakeS3) serveBucket(w http.ResponseWriter, r *http.Request, bucket string, body []byte) {
	switch {
	case r.Method == "HEAD":
		if !f.buckets[bucket] {
			w.WriteHeader(404)
		}
	case r.Method == "PUT":
		if f.buckets[bucket] {
			s3Error(w, 409, "BucketAlreadyOwnedByYou")
			return
		}
		var cfg struct{ LocationConstraint string }
		if xml.Unmarshal(body, &cfg) != nil || cfg.LocationConstraint != "eu-north-1" {
			s3Error(w, 400, "InvalidLocationConstraint")
			return
		}
		f.buckets[bucket] = true
	case r.Method == "GET" && r.URL.Query().Get("list-type") == "2":
		if !f.buckets[bucket] {
			s3Error(w, 404, "NoSuchBucket")
			return
		}
		prefix, after := r.URL.Query().Get("prefix"), r.URL.Query().Get("continuation-token")
		var keys []string
		for id := range f.objects {
			if k, ok := strings.CutPrefix(id, bucket+"/"); ok && strings.HasPrefix(k, prefix) && k > after {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		type content struct {
			Key          string
			Size         int
			LastModified string
		}
		var out struct {
			XMLName               xml.Name `xml:"http://s3.amazonaws.com/doc/2006-03-01/ ListBucketResult"`
			IsTruncated           bool
			NextContinuationToken string `xml:",omitempty"`
			Contents              []content
		}
		if len(keys) > f.pageSize {
			keys, out.IsTruncated = keys[:f.pageSize], true
			out.NextContinuationToken = keys[len(keys)-1]
		}
		for _, k := range keys {
			o := f.objects[bucket+"/"+k]
			out.Contents = append(out.Contents, content{k, len(o.data), o.mod.UTC().Format("2006-01-02T15:04:05.000Z")})
		}
		w.Write([]byte(xml.Header))
		xml.NewEncoder(w).Encode(out)
	default:
		s3Error(w, 405, "MethodNotAllowed")
	}
}

// checkSignature signs again the request as received, over the headers it
// says it signed, and compares.
func (f *fakeS3) checkSignature(r *http.Request, body []byte) error {
	auth := r.Header.Get("Authorization")
	_, signed, ok := strings.Cut(auth, "SignedHeaders=")
	if !ok {
		return fmt.Errorf("authorization %q", auth)
	}
	signed, _, _ = strings.Cut(signed, ",")
	sum := sha256.Sum256(body)
	if got := r.Header.Get("X-Amz-Content-Sha256"); got != hex.EncodeToString(sum[:]) {
		return fmt.Errorf("x-amz-content-sha256 %s, body hashes to %x", got, sum)
	}
	when, err := time.Parse("20060102T150405Z", r.Header.Get("X-Amz-Date"))
	if err != nil {
		return err
	}
	again, err := http.NewRequest(r.Method, "http://"+r.Host+r.RequestURI, nil)
	if err != nil {
		return err
	}
	again.ContentLength = int64(len(body))
	for _, h := range strings.Split(signed, ";") {
		if h != "host" && h != "content-length" {
			again.Header[http.CanonicalHeaderKey(h)] = r.Header.Values(h)
		}
	}
	err = v4.NewSigner().SignHTTP(context.Background(), aws.Credentials{AccessKeyID: fakeKeyID, SecretAccessKey: fakeSecret},
		again, r.Header.Get("X-Amz-Content-Sha256"), "s3", "eu-north-1", when,
		func(o *v4.SignerOptions) { o.DisableURIPathEscaping = true })
	if err != nil {
		return err
	}
	if want := again.Header.Get("Authorization"); want != auth {
		return fmt.Errorf("signature\n %s\nwant\n %s", auth, want)
	}
	return nil
}
