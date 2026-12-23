package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
)

// sign gives an S3 request without a query its SigV4 Authorization header, which covers the host and
// every header already set. https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html
func sign(request *http.Request, accessKeyID, secretAccessKey, region string) {
	headers := map[string]string{"host": request.URL.Host}
	for name, values := range request.Header {
		headers[strings.ToLower(name)] = strings.TrimSpace(strings.Join(values, ","))
	}
	names := slices.Sorted(maps.Keys(headers))
	canonical := request.Method + "\n" + request.URL.EscapedPath() + "\n\n"
	for _, name := range names {
		canonical += name + ":" + headers[name] + "\n"
	}
	signedHeaders := strings.Join(names, ";")
	canonical += "\n" + signedHeaders + "\n" + headers["x-amz-content-sha256"]
	// The scope opens with the day, the eight digits of x-amz-date before its time.
	scopeParts := []string{headers["x-amz-date"][:8], region, "s3", "aws4_request"}
	scope := strings.Join(scopeParts, "/")
	key := []byte("AWS4" + secretAccessKey)
	for _, part := range append(scopeParts, "AWS4-HMAC-SHA256\n"+headers["x-amz-date"]+"\n"+scope+"\n"+fmt.Sprintf("%x", sha256.Sum256([]byte(canonical)))) {
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte(part))
		key = mac.Sum(nil)
	}
	request.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+accessKeyID+"/"+scope+", SignedHeaders="+signedHeaders+", Signature="+hex.EncodeToString(key))
}
