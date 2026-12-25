package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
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

// latestLimit bounds the read of latestObject.
const latestLimit = 1 << 20

// readLimit is the longest read that releaseHandler answers, which admits latestObject and a chunk.
const readLimit = max(chunkSize, latestLimit)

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
	return readRange(response.Body, object, length)
}

// serveReleases answers update's reads of the release bucket on the listening socket that it gets as descriptor 3,
// so the process that reaches IMDS and the network runs unprivileged, apart from the one that writes the disk.
func serveReleases(arguments []string) error {
	if err := parseFlags(flag.NewFlagSet("serve-releases", flag.ContinueOnError), arguments); err != nil {
		return err
	}
	source, err := openBucket()
	if err != nil {
		return err
	}
	listener, err := net.FileListener(os.NewFile(3, "releases"))
	if err != nil {
		return err
	}
	return http.Serve(listener, releaseHandler(source))
}

func releaseHandler(source fetcher) http.HandlerFunc {
	return func(response http.ResponseWriter, request *http.Request) {
		offset, offsetError := strconv.ParseInt(request.URL.Query().Get("offset"), 10, 64)
		length, lengthError := strconv.ParseInt(request.URL.Query().Get("length"), 10, 64)
		if offsetError != nil || lengthError != nil || offset < 0 || length <= 0 || length > readLimit {
			http.Error(response, "the read takes an offset and a length", http.StatusBadRequest)
			return
		}
		data, err := source.get(strings.TrimPrefix(request.URL.Path, "/"), offset, length)
		if err != nil {
			http.Error(response, err.Error(), http.StatusBadGateway)
			return
		}
		// A broken connection leaves update a short answer, which fails its hash or signature check.
		_, _ = response.Write(data)
	}
}

func readRange(body io.Reader, object string, length int64) ([]byte, error) {
	// One byte past the range shows an answer that is too long.
	data, err := io.ReadAll(io.LimitReader(body, length+1))
	if err == nil && int64(len(data)) > length {
		err = fmt.Errorf("the answer for %s is longer than the %d bytes asked for", object, length)
	}
	return data, err
}

// releaseSocket is the fetcher that reads through serve-releases, whose answers update checks (see docs/vm.md).
type releaseSocket struct{ client http.Client }

// newReleaseSocket returns a releaseSocket whose reads outlast the server's own limit on a read of the bucket.
func newReleaseSocket(path string) *releaseSocket {
	return &releaseSocket{http.Client{Timeout: 330 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", path)
		},
	}}}
}

func (s *releaseSocket) get(object string, offset, length int64) ([]byte, error) {
	response, err := s.client.Get((&url.URL{Scheme: "http", Host: "releases", Path: "/" + object,
		RawQuery: url.Values{"offset": {strconv.FormatInt(offset, 10)}, "length": {strconv.FormatInt(length, 10)}}.Encode()}).String())
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		message, err := io.ReadAll(io.LimitReader(response.Body, 1<<10))
		return nil, errors.Join(err, fmt.Errorf("serve-releases answered %s with %s: %s", object, response.Status, strings.TrimSpace(string(message))))
	}
	return readRange(response.Body, object, length)
}
