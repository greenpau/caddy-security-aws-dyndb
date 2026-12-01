// Package tests3 provides a local versioned S3 fixture for TLS consumer tests.
package tests3

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

const (
	bucketName = "private-file-vault"
	region     = "us-east-1"
	owner      = "123456789012"
	marker     = "x-amz-meta-authcrunch-retired"
	maxChunk   = (1 << 20) + 16
)

var signatureShape = regexp.MustCompile(`^AWS4-HMAC-SHA256 Credential=local/([0-9]{8})/` + region + `/s3/aws4_request, SignedHeaders=([a-z0-9;-]+), Signature=[a-f0-9]{64}$`)

// Object is a detached snapshot of a single object version.
type Object struct {
	Key        string
	Version    string
	Ciphertext []byte
	Digest     [32]byte
	Retired    bool
	Latest     bool
}

// Bucket serves S3 operations on a private test bucket at Endpoint. It checks
// the shape and scope of SigV4 authorization using local test credentials.
type Bucket struct {
	Endpoint            string
	Bucket              string
	Region              string
	ExpectedBucketOwner string

	t       testing.TB
	mu      sync.Mutex
	next    uint64
	objects map[string][]Object
}

// Open starts a versioned loopback S3 fixture with an isolated object namespace.
func Open(t testing.TB) *Bucket {
	t.Helper()
	t.Setenv("AWS_ACCESS_KEY_ID", "local")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "local")
	t.Setenv("AWS_SESSION_TOKEN", "")
	b := &Bucket{
		Bucket: bucketName, Region: region, ExpectedBucketOwner: owner,
		t: t, objects: make(map[string][]Object),
	}
	server := httptest.NewServer(http.HandlerFunc(b.serve))
	t.Cleanup(server.Close)
	b.Endpoint = server.URL
	return b
}

// Objects returns all retained versions, sorted by key with each latest first.
func (b *Bucket) Objects() []Object {
	objects := b.snapshot()
	for index := range objects {
		objects[index].Ciphertext = bytes.Clone(objects[index].Ciphertext)
	}
	return objects
}

func (b *Bucket) snapshot() []Object {
	b.mu.Lock()
	defer b.mu.Unlock()
	var objects []Object
	for _, key := range slices.Sorted(maps.Keys(b.objects)) {
		for index, object := range b.objects[key] {
			object.Latest = index == 0
			objects = append(objects, object)
		}
	}
	return objects
}

func (b *Bucket) serve(w http.ResponseWriter, r *http.Request) {
	if !signedRequest(r) {
		b.invalid(w, r, "missing or incorrect signed S3 request headers")
		return
	}
	base := "/" + bucketName
	query := r.URL.Query()
	if r.URL.Path == base {
		switch {
		case r.Method == http.MethodHead:
			w.Header().Set("x-amz-bucket-region", region)
		case r.Method == http.MethodGet && query.Has("versioning"):
			w.Header().Set("Content-Type", "application/xml")
			_, _ = io.WriteString(w, "<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>")
		case r.Method == http.MethodGet && query.Has("versions"):
			b.list(w, r)
		default:
			b.invalid(w, r, "unsupported bucket operation")
		}
		return
	}
	key, found := strings.CutPrefix(r.URL.Path, base+"/")
	if !found || key == "" {
		b.invalid(w, r, "unexpected bucket or missing object key")
		return
	}
	version := query.Get("versionId")
	switch r.Method {
	case http.MethodPut:
		b.put(w, r, key)
	case http.MethodGet, http.MethodHead:
		b.get(w, r, key, version)
	case http.MethodDelete:
		b.delete(w, r, key, version)
	default:
		b.invalid(w, r, "unsupported object operation")
	}
}

func signedRequest(r *http.Request) bool {
	auth := signatureShape.FindStringSubmatch(r.Header.Get("Authorization"))
	if auth == nil || !strings.HasPrefix(r.Header.Get("x-amz-date"), auth[1]+"T") ||
		r.Header.Get("x-amz-expected-bucket-owner") != owner || r.Header.Get("x-amz-acl") != "" {
		return false
	}
	signed := strings.Split(auth[2], ";")
	for _, name := range []string{"host", "x-amz-content-sha256", "x-amz-date", "x-amz-expected-bucket-owner"} {
		if !slices.Contains(signed, name) {
			return false
		}
	}
	for _, name := range []string{"if-match", "if-none-match", "x-amz-checksum-mode", "x-amz-checksum-sha256", marker} {
		if r.Header.Get(name) != "" && !slices.Contains(signed, name) {
			return false
		}
	}
	return true
}

func (b *Bucket) put(w http.ResponseWriter, r *http.Request, key string) {
	ifMatch, ifAbsent := r.Header.Get("If-Match"), r.Header.Get("If-None-Match")
	if !(ifMatch == "" && ifAbsent == "*" || ifMatch != "" && ifAbsent == "") || r.URL.Query().Has("versionId") {
		b.invalid(w, r, "PUT needs a single object precondition")
		return
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, maxChunk+1))
	digest := sha256.Sum256(data)
	checksum := base64.StdEncoding.EncodeToString(digest[:])
	retired := r.Header.Get(marker)
	dataShape := retired == "" && len(data) >= 16 && ifAbsent == "*"
	markerShape := retired == "1" && len(data) == 0
	if err != nil || int64(len(data)) != r.ContentLength || len(data) > maxChunk ||
		r.Header.Get("x-amz-checksum-sha256") != checksum || r.Header.Get("x-amz-content-sha256") != hex.EncodeToString(digest[:]) ||
		!(dataShape || markerShape) {
		b.invalid(w, r, "incorrect ciphertext or marker body, length, checksum, or precondition")
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	versions := b.objects[key]
	if ifAbsent == "*" && len(versions) != 0 || ifMatch != "" && len(versions) != 0 && ifMatch != etag(versions[0]) {
		writeError(w, http.StatusPreconditionFailed, "PreconditionFailed")
		return
	}
	if ifMatch != "" && len(versions) == 0 {
		writeError(w, http.StatusNotFound, "NoSuchKey")
		return
	}
	b.next++
	object := Object{Key: key, Version: "version/" + strconv.FormatUint(b.next, 10), Ciphertext: data, Digest: digest, Retired: retired == "1"}
	b.objects[key] = append([]Object{object}, versions...)
	w.Header().Set("x-amz-version-id", object.Version)
	w.Header().Set("x-amz-checksum-sha256", checksum)
	w.Header().Set("ETag", etag(object))
}

func (b *Bucket) get(w http.ResponseWriter, r *http.Request, key, version string) {
	if r.Header.Get("x-amz-checksum-mode") != "ENABLED" {
		b.invalid(w, r, "object read needs checksum mode")
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, object := range b.objects[key] {
		if version != "" && version != object.Version {
			continue
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(object.Ciphertext)))
		w.Header().Set("x-amz-version-id", object.Version)
		w.Header().Set("x-amz-checksum-sha256", base64.StdEncoding.EncodeToString(object.Digest[:]))
		w.Header().Set("ETag", etag(object))
		if object.Retired {
			w.Header().Set(marker, "1")
		}
		if r.Method == http.MethodGet {
			_, _ = w.Write(object.Ciphertext)
		}
		return
	}
	if version != "" {
		writeError(w, http.StatusNotFound, "NoSuchVersion")
		return
	}
	writeError(w, http.StatusNotFound, "NoSuchKey")
}

func (b *Bucket) delete(w http.ResponseWriter, r *http.Request, key, version string) {
	if version == "" {
		b.invalid(w, r, "versioned object deletion needs the exact version ID")
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	versions := b.objects[key]
	for index, object := range versions {
		if object.Version == version {
			b.objects[key] = slices.Delete(versions, index, index+1)
			w.Header().Set("x-amz-version-id", version)
			break
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

type versionEntry struct {
	Key      string
	Version  string `xml:"VersionId"`
	IsLatest bool
	Size     int
}

type versionPage struct {
	XMLName             xml.Name `xml:"ListVersionsResult"`
	IsTruncated         bool
	NextKeyMarker       string         `xml:",omitempty"`
	NextVersionIDMarker string         `xml:"NextVersionIdMarker,omitempty"`
	Versions            []versionEntry `xml:"Version"`
}

func (b *Bucket) list(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	prefix, afterKey, afterVersion := query.Get("prefix"), query.Get("key-marker"), query.Get("version-id-marker")
	if prefix == "" || (afterKey == "") != (afterVersion == "") {
		b.invalid(w, r, "version list needs an object prefix and a complete cursor")
		return
	}
	var page versionPage
	var foundCursor bool
	for _, object := range b.snapshot() {
		if !strings.HasPrefix(object.Key, prefix) {
			continue
		}
		if afterKey != "" && !foundCursor {
			foundCursor = object.Key == afterKey && object.Version == afterVersion
			continue
		}
		if len(page.Versions) > 0 {
			page.IsTruncated = true
			page.NextKeyMarker, page.NextVersionIDMarker = page.Versions[0].Key, page.Versions[0].Version
			break
		}
		page.Versions = append(page.Versions, versionEntry{Key: object.Key, Version: object.Version, IsLatest: object.Latest, Size: len(object.Ciphertext)})
	}
	if afterKey != "" && !foundCursor {
		writeError(w, http.StatusBadRequest, "InvalidArgument")
		return
	}
	w.Header().Set("Content-Type", "application/xml")
	_ = xml.NewEncoder(w).Encode(page)
}

func (b *Bucket) invalid(w http.ResponseWriter, r *http.Request, message string) {
	b.t.Errorf("S3 fixture %s %s: %s", r.Method, r.URL.Path, message)
	writeError(w, http.StatusBadRequest, "InvalidRequest")
}

func etag(object Object) string { return `"` + hex.EncodeToString(object.Digest[:]) + `"` }

func writeError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, "<Error><Code>%s</Code></Error>", code)
}
