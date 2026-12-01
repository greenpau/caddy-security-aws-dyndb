package tests3

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"io"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/signer/v4"
)

func TestBucketKeepsFencedVersion(t *testing.T) {
	bucket := Open(t)
	base := bucket.Endpoint + "/" + bucket.Bucket
	key := "unit/opaque"
	data := bytes.Repeat([]byte{0xac}, 32)
	getChecksum := http.Header{"X-Amz-Checksum-Mode": {"ENABLED"}}
	absent := http.Header{"If-None-Match": {"*"}}
	request := func(method, target string, body []byte, headers http.Header, wantStatus int) (http.Header, []byte) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, base+target, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		for k, values := range headers {
			req.Header[k] = values
		}
		digest := sha256.Sum256(body)
		payload := hex.EncodeToString(digest[:])
		req.Header.Set("x-amz-expected-bucket-owner", bucket.ExpectedBucketOwner)
		req.Header.Set("x-amz-content-sha256", payload)
		if method == http.MethodPut {
			req.Header.Set("x-amz-checksum-sha256", base64.StdEncoding.EncodeToString(digest[:]))
		}
		if err := v4.NewSigner().SignHTTP(t.Context(), aws.Credentials{AccessKeyID: "local", SecretAccessKey: "local"}, req, payload, "s3", bucket.Region, time.Now()); err != nil {
			t.Fatal(err)
		}
		response, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		contents, err := io.ReadAll(response.Body)
		if err != nil || response.StatusCode != wantStatus {
			t.Fatalf("%s %s = HTTP %d %s, %v", method, target, response.StatusCode, contents, err)
		}
		return response.Header, contents
	}
	response, _ := request(http.MethodHead, "", nil, nil, http.StatusOK)
	if response.Get("x-amz-bucket-region") != bucket.Region {
		t.Fatal("missing region from bucket preflight")
	}
	request(http.MethodGet, "?versioning", nil, nil, http.StatusOK)
	request(http.MethodHead, "/"+key, nil, getChecksum, http.StatusNotFound)
	response, _ = request(http.MethodPut, "/"+key, data, absent, http.StatusOK)
	version := response.Get("x-amz-version-id")
	request(http.MethodPut, "/"+key, data, absent, http.StatusPreconditionFailed)
	previous := "/" + key + "?versionId=" + url.QueryEscape(version)
	_, got := request(http.MethodGet, previous, nil, getChecksum, http.StatusOK)
	if !bytes.Equal(got, data) {
		t.Fatal("wrong original ciphertext")
	}
	wrong := http.Header{"If-Match": {`"incorrect"`}, marker: {"1"}}
	request(http.MethodPut, "/"+key, nil, wrong, http.StatusPreconditionFailed)
	matched := http.Header{"If-Match": {response.Get("ETag")}, marker: {"1"}}
	request(http.MethodPut, "/"+key, nil, matched, http.StatusOK)
	request(http.MethodPut, "/"+key, data, absent, http.StatusPreconditionFailed)
	objects := bucket.Objects()
	if len(objects) != 2 || !objects[0].Retired || !objects[0].Latest || objects[1].Latest || objects[1].Version != version || objects[1].Digest != sha256.Sum256(data) {
		t.Fatalf("incorrect retained versions: %+v", objects)
	}
	objects[1].Ciphertext[0] ^= 1
	if !bytes.Equal(bucket.Objects()[1].Ciphertext, data) {
		t.Fatal("snapshot exposes contents by reference")
	}
	list := "?versions&prefix=" + url.QueryEscape(key)
	_, pageBody := request(http.MethodGet, list, nil, nil, http.StatusOK)
	var page versionPage
	if err := xml.Unmarshal(pageBody, &page); err != nil || len(page.Versions) != 1 || !page.IsTruncated || !page.Versions[0].IsLatest {
		t.Fatalf("first version page = %+v, %v", page, err)
	}
	_, pageBody = request(http.MethodGet, list+"&key-marker="+url.QueryEscape(page.NextKeyMarker)+"&version-id-marker="+url.QueryEscape(page.NextVersionIDMarker), nil, nil, http.StatusOK)
	page = versionPage{}
	if err := xml.Unmarshal(pageBody, &page); err != nil || len(page.Versions) != 1 || page.IsTruncated || page.Versions[0].Version != version {
		t.Fatalf("second version page = %+v, %v", page, err)
	}
	request(http.MethodDelete, previous, nil, nil, http.StatusNoContent)
	request(http.MethodGet, previous, nil, getChecksum, http.StatusNotFound)
	if objects := bucket.Objects(); len(objects) != 1 || !objects[0].Retired || !objects[0].Latest || len(objects[0].Ciphertext) != 0 {
		t.Fatalf("retirement lost its fence or kept old bytes: %+v", objects)
	}
}
