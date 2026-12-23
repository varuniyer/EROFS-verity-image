package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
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

// configurationDirectory is in the verity-protected image, so /etc's overlay is all that could change it, and
// only root in the running VM writes the overlay.
const configurationDirectory = "/etc/image-update"

// configuration is config.json. A test sets Endpoint and Metadata to stand-ins for the bucket and IMDS.
type configuration struct {
	Bucket   string  `json:"bucket"`
	Endpoint *string `json:"endpoint"`
	Metadata *string `json:"metadata"`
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
	opened := &bucket{client: http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil}}}
	if err := json.Unmarshal(encoded, &opened.configuration); err != nil {
		return nil, err
	}
	return opened, nil
}

func (b *bucket) request(method, path string, header http.Header) (string, error) {
	metadata := "http://169.254.169.254"
	if b.configuration.Metadata != nil {
		metadata = *b.configuration.Metadata
	}
	request, err := http.NewRequest(method, metadata+path, nil)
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
// curl signs the request with SigV4.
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
	answer, err := b.request("GET", "/latest/meta-data/iam/security-credentials/"+strings.TrimSpace(role), authorized)
	if err != nil {
		return nil, err
	}
	var credentials struct{ AccessKeyID, SecretAccessKey, Token string }
	if err := json.Unmarshal([]byte(answer), &credentials); err != nil {
		return nil, errors.New("IMDS's credentials must be JSON")
	}
	for _, value := range []string{credentials.AccessKeyID, credentials.SecretAccessKey, credentials.Token} {
		if !regexp.MustCompile(`^[!#-\[\]-~]+$`).MatchString(value) {
			return nil, errors.New("IMDS's credentials hold a character that curl's configuration cannot quote")
		}
	}
	if !regexp.MustCompile(`^[a-z0-9-]+$`).MatchString(region) {
		return nil, fmt.Errorf("IMDS names the region %q", region)
	}
	endpoint := "https://" + b.configuration.Bucket + ".s3." + region + ".amazonaws.com"
	if b.configuration.Endpoint != nil {
		endpoint = *b.configuration.Endpoint
	}
	// -q comes first, so curl skips .curlrc. --max-filesize and --range bound what an answer can hold.
	data, err := run([]byte(fmt.Sprintf("user = \"%s:%s\"\nheader = \"X-Amz-Security-Token: %s\"\n", credentials.AccessKeyID, credentials.SecretAccessKey, credentials.Token)), "curl", "-q", "-sS", "--fail", "--config", "-", "--aws-sigv4", "aws:amz:"+region+":s3",
		"--header", "x-amz-content-sha256: UNSIGNED-PAYLOAD", "--connect-timeout", "10", "--max-time", "300",
		"--max-filesize", strconv.FormatInt(length, 10), "--range", fmt.Sprintf("%d-%d", offset, offset+length-1), endpoint+"/"+object)
	if err == nil && int64(len(data)) > length {
		err = fmt.Errorf("the answer for %s is longer than the %d bytes asked for", object, length)
	}
	return data, err
}
