package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"
)

// Each release keeps its files under its own prefix, so publishing one leaves those of the others in place.
func objectName(release uint64, file string) string {
	return fmt.Sprintf("releases/%d/%s", release, file)
}

// latestObject holds the newest release's base64 signature, a newline, and the signed manifest, so one put
// replaces both.
const latestObject = "latest"

// configurationDirectory is in the verity-protected image, so /etc's overlay is all that could change it, and
// only root in the running VM writes the overlay.
var configurationDirectory = "/etc/erofs-verity-image"

// configuration is config.json. RoleBuckets maps an instance role to the bucket that a VM with that role reads
// in place of Bucket. A test sets Endpoint and Metadata to stand-ins for the bucket and IMDS.
type configuration struct {
	Bucket      string            `json:"bucket"`
	RoleBuckets map[string]string `json:"role_buckets"`
	Endpoint    *string           `json:"endpoint"`
	Metadata    *string           `json:"metadata"`
}

// bucket reads objects of the release bucket as the VM's instance role.
type bucket struct {
	configuration configuration
	client        http.Client
}

func openBucket() (*bucket, error) {
	encoded, err := os.ReadFile(configurationDirectory + "/config.json")
	if err != nil {
		return nil, err
	}
	var parsed configuration
	if err := json.Unmarshal(encoded, &parsed); err != nil {
		return nil, err
	}
	return newBucket(parsed), nil
}

// newBucket returns a bucket whose client connects directly, returns a redirect as the answer, and verifies
// TLS certificates against the image's CA bundle. A connection, with its TLS handshake, takes at most 10 seconds.
func newBucket(parsed configuration) *bucket {
	return &bucket{configuration: parsed, client: http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			Proxy:                  nil,
			DialTLSContext:         (&tls.Dialer{NetDialer: &net.Dialer{Timeout: 10 * time.Second}}).DialContext,
			DisableCompression:     true,
			MaxResponseHeaderBytes: 300 << 10,
		},
	}}
}

func (b *bucket) request(method, path string, header http.Header) (string, error) {
	metadata := "http://169.254.169.254"
	if b.configuration.Metadata != nil {
		metadata = *b.configuration.Metadata
	}
	deadline, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(deadline, method, metadata+path, nil)
	if err != nil {
		return "", err
	}
	request.Header = header
	response, err := b.client.Do(request)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 1<<16))
	if err == nil && response.StatusCode != http.StatusOK {
		err = fmt.Errorf("IMDS answered %s with %s", path, response.Status)
	}
	return string(body), err
}

// get returns length bytes of the object from offset, or the rest of a shorter object.
func (b *bucket) get(object string, offset, length int64) ([]byte, error) {
	token, err := b.request("PUT", "/latest/api/token", http.Header{"X-Aws-Ec2-Metadata-Token-Ttl-Seconds": {"60"}})
	if err != nil {
		return nil, err
	}
	authorized := http.Header{"X-Aws-Ec2-Metadata-Token": {token}}
	region, err := b.request("GET", "/latest/meta-data/placement/region", authorized)
	if err != nil {
		return nil, err
	}
	role, err := b.request("GET", "/latest/meta-data/iam/security-credentials/", authorized)
	if err != nil {
		return nil, err
	}
	role = strings.TrimSpace(role)
	answer, err := b.request("GET", "/latest/meta-data/iam/security-credentials/"+role, authorized)
	if err != nil {
		return nil, err
	}
	var credentials struct{ AccessKeyID, SecretAccessKey, Token string }
	if err := json.Unmarshal([]byte(answer), &credentials); err != nil {
		return nil, errors.New("IMDS's credentials must be JSON")
	}
	for _, value := range []string{credentials.AccessKeyID, credentials.SecretAccessKey, credentials.Token} {
		if !regexp.MustCompile(`^[!-~]+$`).MatchString(value) {
			return nil, errors.New("IMDS's credentials must be nonempty printable ASCII without spaces")
		}
	}
	if !regexp.MustCompile(`^[a-z0-9-]+$`).MatchString(region) {
		return nil, fmt.Errorf("IMDS names the region %q", region)
	}
	name, ok := b.configuration.RoleBuckets[role]
	if !ok {
		name = b.configuration.Bucket
	}
	endpoint := "https://" + name + ".s3." + region + ".amazonaws.com"
	if b.configuration.Endpoint != nil {
		endpoint = *b.configuration.Endpoint
	}
	deadline, cancel := context.WithTimeout(context.Background(), 300*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(deadline, "GET", endpoint+"/"+object, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", offset, offset+length-1))
	request.Header.Set("X-Amz-Content-Sha256", "UNSIGNED-PAYLOAD")
	request.Header.Set("X-Amz-Date", time.Now().UTC().Format("20060102T150405Z"))
	request.Header.Set("X-Amz-Security-Token", credentials.Token)
	sign(request, credentials.AccessKeyID, credentials.SecretAccessKey, region)
	response, err := b.client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	// S3 answers a range that it can satisfy with 206 Partial Content.
	if response.StatusCode != http.StatusPartialContent {
		return nil, fmt.Errorf("S3 answered %s with %s", object, response.Status)
	}
	// One byte past the range shows an answer that is too long.
	data, err := io.ReadAll(io.LimitReader(response.Body, length+1))
	if err == nil && int64(len(data)) > length {
		err = fmt.Errorf("the answer for %s is longer than the %d bytes asked for", object, length)
	}
	return data, err
}
