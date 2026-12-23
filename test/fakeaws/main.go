// fakeaws stands in for IMDS and the release bucket in the VM test. It serves the files of a directory and
// checks that each request for one carries the SigV4 signature and token of the credentials IMDS returned.
package main

import (
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
)

func main() {
	log.Fatal(http.ListenAndServe(os.Args[1], http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if answer, found := map[string]string{
			"/latest/api/token":                                  "imds-token",
			"/latest/meta-data/placement/region":                 "us-east-2",
			"/latest/meta-data/iam/security-credentials/":        "vm-role",
			"/latest/meta-data/iam/security-credentials/vm-role": `{"AccessKeyId":"AKIAEXAMPLE","SecretAccessKey":"secret/+=","Token":"session+/="}`,
		}[request.URL.Path]; found {
			fmt.Fprint(response, answer)
			return
		}
		if request.Header.Get("X-Amz-Security-Token") != "session+/=" || !strings.HasPrefix(request.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/") {
			http.Error(response, "unsigned", http.StatusForbidden)
			return
		}
		http.FileServer(http.Dir(os.Args[2])).ServeHTTP(response, request)
	})))
}
