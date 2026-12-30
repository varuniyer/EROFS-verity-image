package main

import (
	"net/http"
	"strings"

	"signed-go-build/sigv4"
)

// sign gives an S3 request without a query its SigV4 Authorization header, which covers the host and
// every header already set.
func sign(request *http.Request, accessKeyID, secretAccessKey, region string) {
	headers := map[string]string{"host": request.URL.Host}
	for name, values := range request.Header {
		headers[strings.ToLower(name)] = strings.TrimSpace(strings.Join(values, ","))
	}
	request.Header.Set("Authorization", sigv4.Authorization(accessKeyID, secretAccessKey, region, "s3", request.Method, request.URL.EscapedPath(), headers["x-amz-content-sha256"], headers))
}
