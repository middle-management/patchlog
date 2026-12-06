package s3blobs

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
)

// clearAWSEnv unsets what the credential chain reads, and points the
// shared files at an empty home.
func clearAWSEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_WEB_IDENTITY_TOKEN_FILE",
		"AWS_ROLE_ARN", "AWS_ROLE_SESSION_NAME", "AWS_PROFILE", "AWS_SHARED_CREDENTIALS_FILE", "AWS_CONFIG_FILE",
		"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_CONTAINER_AUTHORIZATION_TOKEN",
		"AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE", "AWS_EC2_METADATA_DISABLED", "AWS_EC2_METADATA_SERVICE_ENDPOINT",
		"AWS_ENDPOINT_URL_STS", "AWS_REGION", "AWS_DEFAULT_REGION"} {
		t.Setenv(k, "")
	}
	t.Setenv("HOME", t.TempDir())
}

// The signatures of AWS's worked examples for S3 ("Signature Calculations
// for the Authorization Header: Transferring Payload in a Single Chunk"),
// computed over requests the client builds: virtual-hosted addressing,
// escaping and the payload hash as S3 checks them.
func TestSigningExamples(t *testing.T) {
	ep, _ := url.Parse("https://s3.amazonaws.com")
	c := newClient(ep, false, "us-east-1", aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
		return aws.Credentials{AccessKeyID: "AKIAIOSFODNN7EXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}, nil
	}))
	c.now = func() time.Time { return time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC) }
	for _, tc := range []struct {
		name   string
		r      request
		signed string
		sig    string
	}{
		{"GET Object", request{method: "GET", bucket: "examplebucket", key: "test.txt", header: http.Header{"Range": {"bytes=0-9"}}},
			"host;range;x-amz-content-sha256;x-amz-date", "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"},
		{"GET Bucket (List Objects)", request{method: "GET", bucket: "examplebucket", query: url.Values{"max-keys": {"2"}, "prefix": {"J"}}},
			"host;x-amz-content-sha256;x-amz-date", "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"},
	} {
		req, err := c.build(context.Background(), tc.r)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.sign(context.Background(), req, emptySHA256); err != nil {
			t.Fatal(err)
		}
		want := "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=" + tc.signed + ", Signature=" + tc.sig
		if got := req.Header.Get("Authorization"); got != want || req.URL.Host != "examplebucket.s3.amazonaws.com" {
			t.Errorf("%s: %s\n %s\nwant\n %s", tc.name, req.URL, got, want)
		}
	}
}

func TestEscapePath(t *testing.T) {
	if got := escapePath("/b/0/ab/x.1-_~ $+é"); got != "/b/0/ab/x.1-_~%20%24%2B%C3%A9" {
		t.Fatal(got)
	}
}

// The store against the fake: every call, signatures checked, listings
// paged.
func TestStoreFake(t *testing.T) {
	f := newFakeS3(t)
	s := f.store(t, "patchlog-test")
	ctx := context.Background()
	if err := s.CreateBucket(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateBucket(ctx); err != nil {
		t.Fatalf("again: %v", err)
	}
	checkStore(t, s.Sub("a b$/c"))
	// Five objects over three pages of two.
	for i := range 5 {
		if err := s.Put(ctx, fmt.Sprintf("k%d", i), []byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
	}
	n := 0
	if err := s.List(ctx, func(name string, _ int64, _ time.Time) error {
		if strings.HasPrefix(name, "k") {
			n++
		}
		return nil
	}); err != nil || n != 5 {
		t.Fatalf("listed %d %v", n, err)
	}
	// An empty object.
	if err := s.Put(ctx, "empty", nil); err != nil {
		t.Fatal(err)
	}
	o, err := s.Open(ctx, "empty")
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	if b, err := io.ReadAll(o); err != nil || len(b) != 0 {
		t.Fatalf("%q %v", b, err)
	}
}

// Throttling and 5xx are retried, up to attempts; other errors aren't.
func TestRetries(t *testing.T) {
	f := newFakeS3(t)
	s := f.store(t, "b")
	ctx := context.Background()
	if err := s.CreateBucket(ctx); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.failNext, f.requests = attempts-1, 0
	f.mu.Unlock()
	if err := s.Put(ctx, "x", []byte("x")); err != nil {
		t.Fatalf("put after %d throttles: %v", attempts-1, err)
	}
	f.mu.Lock()
	f.failNext, f.requests = attempts, 0
	f.mu.Unlock()
	if err := s.Put(ctx, "x", []byte("x")); errorCode(err) != "SlowDown" || f.requests != attempts {
		t.Fatalf("throttled throughout: %v after %d requests", err, f.requests)
	}
	f.mu.Lock()
	f.answer, f.requests = 403, 0
	f.mu.Unlock()
	if err := s.Put(ctx, "x", []byte("x")); errorCode(err) != "AccessDenied" || f.requests != 1 {
		t.Fatalf("denied: %v after %d requests", err, f.requests)
	}
}

func TestOpenRegion(t *testing.T) {
	clearAWSEnv(t)
	if _, err := Open(context.Background(), "s3://b"); err == nil || !strings.Contains(err.Error(), "region") {
		t.Fatalf("no region: %v", err)
	}
	t.Setenv("AWS_REGION", "cn-north-1")
	s, err := Open(context.Background(), "s3://b")
	if err != nil || s.c.endpoint.String() != "https://s3.cn-north-1.amazonaws.com.cn" || s.c.pathStyle {
		t.Fatalf("%v %v", s.c.endpoint, err)
	}
	if s, _ := Open(context.Background(), "s3://my.bucket"); !s.c.pathStyle {
		t.Fatal("a dotted bucket name addressed by host")
	}
	if s, _ := Open(context.Background(), "s3://b?endpoint=http://localhost:8333"); !s.c.pathStyle || s.c.region != "cn-north-1" {
		t.Fatalf("%+v", s.c)
	}
	if _, err := Open(context.Background(), "s3://b?endpoint=localhost:8333"); err == nil {
		t.Fatal("an endpoint without a scheme")
	}
}

func retrieve(t *testing.T) (aws.Credentials, error) {
	t.Helper()
	p, _, err := loadConfig(context.Background(), "eu-north-1")
	if err != nil {
		return aws.Credentials{}, err
	}
	return p.Retrieve(context.Background())
}

// The SDK's loader is wired in: keys from the environment, else from the
// profile's shared files, and the region from the profile.
func TestCredentials(t *testing.T) {
	clearAWSEnv(t)
	t.Setenv("AWS_ACCESS_KEY_ID", "env-id")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "env-secret")
	t.Setenv("AWS_SESSION_TOKEN", "env-token")
	if c, err := retrieve(t); err != nil || c.AccessKeyID != "env-id" || c.SessionToken != "env-token" {
		t.Fatalf("%+v %v", c, err)
	}

	clearAWSEnv(t)
	home := os.Getenv("HOME")
	os.MkdirAll(filepath.Join(home, ".aws"), 0o700)
	os.WriteFile(filepath.Join(home, ".aws", "credentials"), []byte("[default]\naws_access_key_id = file-id\naws_secret_access_key = file-secret\n[other]\naws_access_key_id = other-id\naws_secret_access_key = other-secret\n"), 0o600)
	os.WriteFile(filepath.Join(home, ".aws", "config"), []byte("[profile other]\nregion = ap-south-1\n"), 0o600)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(home, ".aws", "credentials"))
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(home, ".aws", "config"))
	if c, err := retrieve(t); err != nil || c.AccessKeyID != "file-id" {
		t.Fatalf("default profile: %+v %v", c, err)
	}
	t.Setenv("AWS_PROFILE", "other")
	if c, err := retrieve(t); err != nil || c.AccessKeyID != "other-id" {
		t.Fatalf("profile other: %+v %v", c, err)
	}
	s, err := Open(context.Background(), "s3://b")
	if err != nil || s.c.region != "ap-south-1" || s.c.endpoint.String() != "https://s3.ap-south-1.amazonaws.com" {
		t.Fatalf("region from the profile: %+v %v", s, err)
	}
}
