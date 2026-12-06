package s3blobs

// Credentials, from the first of these sources that is configured, as the
// AWS SDKs look for them:
//
//  1. AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY (and AWS_SESSION_TOKEN);
//  2. AWS_WEB_IDENTITY_TOKEN_FILE and AWS_ROLE_ARN: a role assumed with
//     STS AssumeRoleWithWebIdentity (Kubernetes service accounts, EKS IRSA);
//  3. the profile AWS_PROFILE names ("default" unless set) in the shared
//     credentials file (AWS_SHARED_CREDENTIALS_FILE, ~/.aws/credentials) or
//     config file (AWS_CONFIG_FILE, ~/.aws/config), with static keys;
//  4. AWS_CONTAINER_CREDENTIALS_RELATIVE_URI or _FULL_URI: the ECS task
//     role, or EKS Pod Identity (with AWS_CONTAINER_AUTHORIZATION_TOKEN[_FILE]);
//  5. the EC2 instance role, through IMDSv2 (unless
//     AWS_EC2_METADATA_DISABLED=true).
//
// A profile that exists but holds no static keys (SSO, role_arn,
// credential_process) is an error rather than a fall through to the
// sources after it. Temporary credentials are cached and refreshed five
// minutes before they expire.

import (
	"bufio"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
)

// metadataTimeout bounds each request to the instance or container
// credential endpoints, which answer at once when they exist.
const metadataTimeout = 5 * time.Second

// defaultCredentials picks the source of credentials (see the top of the
// file); region is where STS is called for a web identity.
func defaultCredentials(region string) (aws.CredentialsProvider, error) {
	if id, secret := os.Getenv("AWS_ACCESS_KEY_ID"), os.Getenv("AWS_SECRET_ACCESS_KEY"); id != "" && secret != "" {
		return static("environment", id, secret, os.Getenv("AWS_SESSION_TOKEN")), nil
	}
	hc := &http.Client{Timeout: metadataTimeout}
	if file, role := os.Getenv("AWS_WEB_IDENTITY_TOKEN_FILE"), os.Getenv("AWS_ROLE_ARN"); file != "" && role != "" {
		return cached(&webIdentity{http: hc, region: region, tokenFile: file, role: role, session: os.Getenv("AWS_ROLE_SESSION_NAME")}), nil
	}
	if p, err := profileCredentials(); p != nil || err != nil {
		return p, err
	}
	if rel, full := os.Getenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"), os.Getenv("AWS_CONTAINER_CREDENTIALS_FULL_URI"); rel != "" || full != "" {
		u := full
		if rel != "" {
			u = "http://169.254.170.2" + rel
		}
		return cached(&container{http: hc, url: u}), nil
	}
	if strings.EqualFold(os.Getenv("AWS_EC2_METADATA_DISABLED"), "true") {
		return nil, errors.New("no AWS credentials: none in the environment, a shared file or a container, and the instance metadata service is disabled")
	}
	endpoint := os.Getenv("AWS_EC2_METADATA_SERVICE_ENDPOINT")
	if endpoint == "" {
		endpoint = "http://169.254.169.254"
	}
	return cached(&imds{http: hc, endpoint: strings.TrimSuffix(endpoint, "/")}), nil
}

func static(source, id, secret, token string) aws.CredentialsProvider {
	creds := aws.Credentials{AccessKeyID: id, SecretAccessKey: secret, SessionToken: token, Source: source}
	return aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return creds, nil })
}

func cached(p aws.CredentialsProvider) aws.CredentialsProvider {
	return aws.NewCredentialsCache(p, func(o *aws.CredentialsCacheOptions) { o.ExpiryWindow = 5 * time.Minute })
}

// --- shared files ----------------------------------------------------------------

// profileCredentials reads the static keys of the profile from the shared
// files: nil, nil if neither file has the profile.
func profileCredentials() (aws.CredentialsProvider, error) {
	name := os.Getenv("AWS_PROFILE")
	if name == "" {
		name = "default"
	}
	home, _ := os.UserHomeDir()
	credsFile := os.Getenv("AWS_SHARED_CREDENTIALS_FILE")
	if credsFile == "" && home != "" {
		credsFile = filepath.Join(home, ".aws", "credentials")
	}
	configFile := os.Getenv("AWS_CONFIG_FILE")
	if configFile == "" && home != "" {
		configFile = filepath.Join(home, ".aws", "config")
	}
	found := false
	for _, f := range []struct{ path, section string }{
		{credsFile, name},
		{configFile, map[bool]string{true: "default", false: "profile " + name}[name == "default"]},
	} {
		if f.path == "" {
			continue
		}
		kv, ok, err := iniSection(f.path, f.section)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.path, err)
		}
		if !ok {
			continue
		}
		found = true
		if kv["aws_access_key_id"] != "" && kv["aws_secret_access_key"] != "" {
			return static("profile "+name, kv["aws_access_key_id"], kv["aws_secret_access_key"], kv["aws_session_token"]), nil
		}
	}
	if found {
		return nil, fmt.Errorf("AWS profile %q has no aws_access_key_id and aws_secret_access_key: SSO, role_arn and credential_process profiles aren't supported; give keys, a web identity, or a container or instance role", name)
	}
	if os.Getenv("AWS_PROFILE") != "" {
		return nil, fmt.Errorf("AWS profile %q is in neither %s nor %s", name, credsFile, configFile)
	}
	return nil, nil
}

// iniSection reads the keys of [section] in an INI file; a missing file
// has no sections.
func iniSection(path, section string) (map[string]string, bool, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	kv := map[string]string{}
	in, found := false, false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case line == "" || line[0] == '#' || line[0] == ';':
		case line[0] == '[' && line[len(line)-1] == ']':
			in = strings.TrimSpace(line[1:len(line)-1]) == section
			found = found || in
		case in:
			if k, v, ok := strings.Cut(line, "="); ok {
				kv[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
			}
		}
	}
	return kv, found, sc.Err()
}

// --- web identity ----------------------------------------------------------------

// webIdentity assumes a role with STS AssumeRoleWithWebIdentity, a call
// that is authenticated by the token rather than signed.
type webIdentity struct {
	http                     *http.Client
	region                   string
	tokenFile, role, session string
}

func (w *webIdentity) Retrieve(ctx context.Context) (aws.Credentials, error) {
	token, err := os.ReadFile(w.tokenFile)
	if err != nil {
		return aws.Credentials{}, fmt.Errorf("web identity token: %w", err)
	}
	session := w.session
	if session == "" {
		session = "patchlog-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	}
	endpoint := os.Getenv("AWS_ENDPOINT_URL_STS")
	switch {
	case endpoint != "":
	case w.region == "":
		endpoint = "https://sts.amazonaws.com"
	default:
		endpoint = "https://sts." + w.region + "." + dnsSuffix(w.region)
	}
	form := url.Values{
		"Action":           {"AssumeRoleWithWebIdentity"},
		"Version":          {"2011-06-15"},
		"RoleArn":          {w.role},
		"RoleSessionName":  {session},
		"WebIdentityToken": {strings.TrimSpace(string(token))},
	}
	req, err := http.NewRequestWithContext(ctx, "POST", endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return aws.Credentials{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var out struct {
		Result struct {
			Credentials struct {
				AccessKeyId, SecretAccessKey, SessionToken string
				Expiration                                 time.Time
			}
		} `xml:"AssumeRoleWithWebIdentityResult"`
	}
	if err := fetch(w.http, req, func(b []byte) error { return xml.Unmarshal(b, &out) }); err != nil {
		return aws.Credentials{}, fmt.Errorf("STS AssumeRoleWithWebIdentity: %w", err)
	}
	c := out.Result.Credentials
	return expiring("web identity", c.AccessKeyId, c.SecretAccessKey, c.SessionToken, c.Expiration)
}

// --- container and instance roles -----------------------------------------------

// roleCredentials is the JSON the container and instance endpoints answer.
type roleCredentials struct {
	AccessKeyId, SecretAccessKey, Token string
	Expiration                          time.Time
}

// container reads the credentials of an ECS task role or EKS Pod Identity.
type container struct {
	http *http.Client
	url  string
}

func (c *container) Retrieve(ctx context.Context) (aws.Credentials, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", c.url, nil)
	if err != nil {
		return aws.Credentials{}, err
	}
	auth := os.Getenv("AWS_CONTAINER_AUTHORIZATION_TOKEN")
	if f := os.Getenv("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE"); f != "" {
		b, err := os.ReadFile(f)
		if err != nil {
			return aws.Credentials{}, fmt.Errorf("container authorization token: %w", err)
		}
		auth = strings.TrimSpace(string(b))
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	var rc roleCredentials
	if err := fetch(c.http, req, func(b []byte) error { return json.Unmarshal(b, &rc) }); err != nil {
		return aws.Credentials{}, fmt.Errorf("container credentials: %w", err)
	}
	return expiring("container role", rc.AccessKeyId, rc.SecretAccessKey, rc.Token, rc.Expiration)
}

// imds reads the instance role's credentials from the EC2 instance
// metadata service, version 2 (a session token first).
type imds struct {
	http     *http.Client
	endpoint string
}

func (m *imds) Retrieve(ctx context.Context) (aws.Credentials, error) {
	fail := func(err error) (aws.Credentials, error) {
		return aws.Credentials{}, fmt.Errorf("instance role (IMDSv2): %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, "PUT", m.endpoint+"/latest/api/token", nil)
	if err != nil {
		return fail(err)
	}
	req.Header.Set("X-Aws-Ec2-Metadata-Token-Ttl-Seconds", "21600")
	var token string
	if err := fetch(m.http, req, func(b []byte) error { token = string(b); return nil }); err != nil {
		return fail(err)
	}
	get := func(path string, decode func([]byte) error) error {
		req, err := http.NewRequestWithContext(ctx, "GET", m.endpoint+"/latest/meta-data/iam/security-credentials/"+path, nil)
		if err != nil {
			return err
		}
		req.Header.Set("X-Aws-Ec2-Metadata-Token", token)
		return fetch(m.http, req, decode)
	}
	var role string
	if err := get("", func(b []byte) error {
		role, _, _ = strings.Cut(strings.TrimSpace(string(b)), "\n")
		if role == "" {
			return errors.New("the instance has no role")
		}
		return nil
	}); err != nil {
		return fail(err)
	}
	var rc roleCredentials
	if err := get(url.PathEscape(role), func(b []byte) error { return json.Unmarshal(b, &rc) }); err != nil {
		return fail(err)
	}
	return expiring("instance role", rc.AccessKeyId, rc.SecretAccessKey, rc.Token, rc.Expiration)
}

// fetch sends req and decodes a 200 answer's body.
func fetch(hc *http.Client, req *http.Request, decode func([]byte) error) error {
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(b[:min(len(b), 512)])))
	}
	return decode(b)
}

func expiring(source, id, secret, token string, expires time.Time) (aws.Credentials, error) {
	if id == "" || secret == "" {
		return aws.Credentials{}, fmt.Errorf("%s: the answer holds no credentials", source)
	}
	return aws.Credentials{AccessKeyID: id, SecretAccessKey: secret, SessionToken: token, Source: source,
		CanExpire: !expires.IsZero(), Expires: expires}, nil
}

// dnsSuffix is the domain of AWS endpoints in a region's partition.
func dnsSuffix(region string) string {
	if strings.HasPrefix(region, "cn-") {
		return "amazonaws.com.cn"
	}
	return "amazonaws.com"
}
