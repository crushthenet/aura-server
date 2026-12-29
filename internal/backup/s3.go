package backup

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// S3Storage implements pure-stdlib AWS SigV4 PUT/GET for AWS S3, Cloudflare R2,
// DigitalOcean Spaces, and MinIO without any external AWS SDK dependency.
type S3Storage struct {
	Endpoint       string // e.g. "https://nyc3.digitaloceanspaces.com" or "https://<acct>.r2.cloudflarestorage.com"
	Region         string // e.g. "us-east-1", "nyc3", "auto"
	Bucket         string
	AccessKeyID    string
	SecretAccessKey string
	ForcePathStyle bool
	Client         *http.Client
}

func NewS3Storage(endpoint, region, bucket, accessKey, secretKey string, forcePathStyle bool) *S3Storage {
	if region == "" {
		region = "us-east-1"
	}
	if endpoint == "" {
		endpoint = fmt.Sprintf("https://s3.%s.amazonaws.com", region)
	}
	return &S3Storage{
		Endpoint:        strings.TrimRight(endpoint, "/"),
		Region:          region,
		Bucket:          strings.Trim(bucket, "/"),
		AccessKeyID:     accessKey,
		SecretAccessKey: secretKey,
		ForcePathStyle:  forcePathStyle,
		Client:          &http.Client{Timeout: 60 * time.Second},
	}
}

func (s *S3Storage) objectURL(remotePath string) (string, error) {
	key := strings.TrimLeft(remotePath, "/")
	u, err := url.Parse(s.Endpoint)
	if err != nil {
		return "", err
	}
	if s.ForcePathStyle {
		u.Path = "/" + s.Bucket + "/" + key
	} else {
		u.Host = s.Bucket + "." + u.Host
		u.Path = "/" + key
	}
	return u.String(), nil
}

func (s *S3Storage) Upload(ctx context.Context, remotePath string, data []byte) (string, error) {
	target, err := s.objectURL(remotePath)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, target, bytes.NewReader(data))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	s.signV4(req, data, time.Now().UTC())

	resp, err := s.Client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return "", fmt.Errorf("s3 upload failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return target, nil
}

func (s *S3Storage) Download(ctx context.Context, remotePath string) ([]byte, error) {
	target, err := s.objectURL(remotePath)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	s.signV4(req, nil, time.Now().UTC())

	resp, err := s.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("s3 download failed (%d)", resp.StatusCode)
	}
	return io.ReadAll(resp.Body)
}

func (s *S3Storage) signV4(req *http.Request, payload []byte, now time.Time) {
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	payloadSum := sha256.Sum256(payload)
	payloadHash := hex.EncodeToString(payloadSum[:])

	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)

	canonicalURI := req.URL.EscapedPath()
	if canonicalURI == "" {
		canonicalURI = "/"
	}
	canonicalHeaders := fmt.Sprintf("host:%s\nx-amz-content-sha256:%s\nx-amz-date:%s\n", req.URL.Host, payloadHash, amzDate)
	signedHeaders := "host;x-amz-content-sha256;x-amz-date"
	canonicalRequest := strings.Join([]string{
		req.Method,
		canonicalURI,
		req.URL.RawQuery,
		canonicalHeaders,
		signedHeaders,
		payloadHash,
	}, "\n")

	crSum := sha256.Sum256([]byte(canonicalRequest))
	scope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, s.Region)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		hex.EncodeToString(crSum[:]),
	}, "\n")

	kDate := hmacSHA256([]byte("AWS4"+s.SecretAccessKey), dateStamp)
	kRegion := hmacSHA256(kDate, s.Region)
	kService := hmacSHA256(kRegion, "s3")
	kSigning := hmacSHA256(kService, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))

	authHeader := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		s.AccessKeyID, scope, signedHeaders, sig)
	req.Header.Set("Authorization", authHeader)
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	_, _ = h.Write([]byte(data))
	return h.Sum(nil)
}
