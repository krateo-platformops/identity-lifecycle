package accountlist

import (
	"bytes"
	"context"
	"crypto/md5" // #nosec G501 -- Content-MD5 is the integrity header of the storage protocol, not a protection
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/cabundle"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/httpx"
)

// callTimeout bounds one entry: a write, and the read that follows a name that is taken.
const callTimeout = 15 * time.Second

// Config says where the list is. The two files hold the login; they are read at every call, so a renewed one needs no restart.
type Config struct {
	Endpoint  string // https://host[:port]
	Region    string
	Bucket    string
	Prefix    string
	PathStyle bool // https://host/bucket/name instead of https://bucket.host/name
	CAFile    string

	AccessKeyIDFile     string
	SecretAccessKeyFile string
}

// On: a list is kept.
func (c Config) On() bool { return c.Endpoint != "" }

// Validate refuses what cannot work.
func (c Config) Validate() error {
	u, err := url.Parse(c.Endpoint)
	switch {
	case err != nil || u.Host == "":
		return fmt.Errorf("the endpoint is not an address")
	case u.Scheme != "https":
		return fmt.Errorf("the endpoint does not start with https://")
	case u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Trim(u.Path, "/") != "":
		return fmt.Errorf("the endpoint is more than https://host or https://host:port")
	case c.Bucket == "":
		return fmt.Errorf("the bucket is missing")
	case c.Region == "":
		return fmt.Errorf("the region is missing")
	case c.AccessKeyIDFile == "" || c.SecretAccessKeyFile == "":
		return fmt.Errorf("the files of the login are missing")
	}
	return nil
}

// Causes of an entry that is not written, as the status, the log and the counter say them.
const (
	CauseLogin       = "LoginUnreadable"
	CauseNotAllowed  = "NotAllowed"
	CauseNoBucket    = "BucketNotFound"
	CauseUnreachable = "StorageUnreachable"
	CauseRefused     = "StorageRefused"
	CauseUnavailable = "StorageUnavailable"
	CauseDifferent   = "NameHoldsAnotherEntry"
)

// An Error is a write or a read that did not succeed. Its text is fixed: it never holds an address, a name or an id.
type Error struct {
	Cause  string
	Status int // the HTTP status, 0 without an answer
	err    error
}

func (e *Error) Error() string {
	if e.Status != 0 {
		return fmt.Sprintf("%s (HTTP %d)", e.Cause, e.Status)
	}
	return e.Cause
}

func (e *Error) Unwrap() error { return e.err }

// causeOf is the cause an error names.
func causeOf(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Cause
	}
	return CauseUnreachable
}

// A Store is the object storage.
type Store struct {
	api    *s3.Client
	bucket string
	prefix string
	// plain: the storage answered that it does not know If-None-Match; entries are written without it from then on.
	plain atomic.Bool
}

// New makes the client. It does not call the storage.
func New(c Config) (*Store, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	var rt http.RoundTripper
	if c.CAFile != "" {
		rt = cabundle.New(c.CAFile, true)
	} else {
		base, _ := http.DefaultTransport.(*http.Transport)
		t := base.Clone()
		t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		rt = t
	}
	endpoint := strings.TrimRight(c.Endpoint, "/")
	api := s3.New(s3.Options{
		BaseEndpoint: &endpoint,
		Region:       c.Region,
		UsePathStyle: c.PathStyle,
		HTTPClient:   &http.Client{Transport: rt, CheckRedirect: httpx.NoRedirect},
		Retryer:      aws.NopRetryer{}, // the Writer repeats
		HTTPSignerV4: freshSigner{},
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			id, err := readKey(c.AccessKeyIDFile)
			if err != nil {
				return aws.Credentials{}, err
			}
			secret, err := readKey(c.SecretAccessKeyFile)
			if err != nil {
				return aws.Credentials{}, err
			}
			return aws.Credentials{AccessKeyID: id, SecretAccessKey: secret, Source: "files"}, nil
		}),
		// Not every provider knows the newer checksums. Put always sends Content-MD5, which a bucket with an object lock demands.
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
		ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired,
	})
	return &Store{api: api, bucket: c.Bucket, prefix: cleanPrefix(c.Prefix)}, nil
}

// freshSigner signs every request with the login it is given. The library's own signer keeps the key it derived for an access key id until
// the day ends, so a secret that was renewed or corrected under the same id would not be used before.
type freshSigner struct{}

func (freshSigner) SignHTTP(ctx context.Context, login aws.Credentials, r *http.Request, payloadHash, service, region string, at time.Time, opts ...func(*v4.SignerOptions)) error {
	// The names in the storage are escaped once, as the library does it for this service.
	once := func(o *v4.SignerOptions) { o.DisableURIPathEscaping = true }
	return v4.NewSigner(once).SignHTTP(ctx, login, r, payloadHash, service, region, at, opts...)
}

func readKey(file string) (string, error) {
	raw, err := os.ReadFile(file) // #nosec G304 -- operator-set path (environment of the component), never request input
	if err != nil {
		return "", &Error{Cause: CauseLogin, err: err}
	}
	v := strings.TrimSpace(string(raw))
	if v == "" {
		return "", &Error{Cause: CauseLogin, err: errors.New("the file is empty")}
	}
	return v, nil
}

// Put writes one entry. nil: the storage confirmed that the entry is there, written now (written) or earlier. A name that holds something
// else is never written over.
func (s *Store) Put(ctx context.Context, e Entry) (written bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	err = s.put(ctx, e, !s.plain.Load())
	if statusOf(err) == http.StatusNotImplemented && !s.plain.Load() {
		s.plain.Store(true)
		err = s.put(ctx, e, false)
	}
	if statusOf(err) != http.StatusPreconditionFailed {
		return err == nil, classified(err)
	}
	there, err := s.get(ctx, s.prefix+e.Name(), "")
	if err != nil {
		return false, err
	}
	if !bytes.Equal(there, e.Body()) {
		return false, &Error{Cause: CauseDifferent}
	}
	return false, nil
}

func (s *Store) put(ctx context.Context, e Entry, ifAbsent bool) error {
	content := e.Body()
	sum := md5.Sum(content) // #nosec G401 -- Content-MD5, see the import
	in := &s3.PutObjectInput{
		Bucket: &s.bucket, Key: aws.String(s.prefix + e.Name()), Body: bytes.NewReader(content),
		ContentType: aws.String("application/json"), ContentMD5: aws.String(base64.StdEncoding.EncodeToString(sum[:])),
	}
	if ifAbsent {
		in.IfNoneMatch = aws.String("*")
	}
	_, err := s.api.PutObject(ctx, in)
	return err
}

// get reads one object, in one version ("" is the newest).
func (s *Store) get(ctx context.Context, key, versionID string) ([]byte, error) {
	in := &s3.GetObjectInput{Bucket: &s.bucket, Key: &key}
	if versionID != "" {
		in.VersionId = &versionID
	}
	out, err := s.api.GetObject(ctx, in)
	if err != nil {
		return nil, classified(err)
	}
	defer out.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(out.Body, maxBody+1))
	if err != nil {
		return nil, &Error{Cause: CauseUnreachable, err: err}
	}
	if len(raw) > maxBody {
		return nil, &Error{Cause: CauseDifferent}
	}
	return raw, nil
}

func statusOf(err error) int {
	var re *awshttp.ResponseError
	if errors.As(err, &re) {
		return re.HTTPStatusCode()
	}
	return 0
}

// classified is the error with its cause; the library's own text stays inside.
func classified(err error) error {
	if err == nil {
		return nil
	}
	var own *Error
	if errors.As(err, &own) {
		return own
	}
	st := statusOf(err)
	var api smithy.APIError
	switch {
	case errors.As(err, &api) && api.ErrorCode() == "NoSuchBucket":
		return &Error{Cause: CauseNoBucket, Status: st, err: err}
	case st == http.StatusUnauthorized || st == http.StatusForbidden:
		return &Error{Cause: CauseNotAllowed, Status: st, err: err}
	case st == 0:
		return &Error{Cause: CauseUnreachable, err: err}
	case st >= 500 || st == http.StatusTooManyRequests || st == http.StatusConflict:
		return &Error{Cause: CauseUnavailable, Status: st, err: err}
	}
	return &Error{Cause: CauseRefused, Status: st, err: err}
}
