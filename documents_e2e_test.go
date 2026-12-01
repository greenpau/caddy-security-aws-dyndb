package dynamodb

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/greenpau/caddy-security-aws-dyndb/internal/testdynamo"
	"github.com/greenpau/caddy-security-aws-dyndb/internal/tests3"
	"github.com/greenpau/go-authcrunch-aws-dyndb/documentsstore"
	"github.com/greenpau/go-authcrunch-aws-dyndb/identitystore"
	"github.com/greenpau/go-authcrunch/pkg/authn/documents"
)

func TestE2ECaddyDynamoDBS3FileVault(t *testing.T) {
	db := testdynamo.Config(t)
	bucket := tests3.Open(t)
	const password = "synthetic-file-vault-account-password"
	accounts, err := identitystore.New(t.Context(), &identitystore.Config{Name: "accounts", Realm: "staff", DynamoDB: db})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = accounts.Close() })
	accountIDs := make(map[string]string)
	for _, username := range []string{"alice", "bob"} {
		account, err := accounts.Create(t.Context(), &identitystore.Account{
			Username: username, Email: username + "@example.test", Roles: []string{"authp/user"},
		}, password)
		if err != nil {
			t.Fatal(err)
		}
		accountIDs[username] = account["id"].(string)
	}
	origin, cert, privateKey, client := newCaddyTLS(t)
	const mount = "/auth"
	const prefix = "test/file-vault"
	const storeName = "staff-vault"
	source := fmt.Sprintf(`{
	admin off
	persist_config off
	auto_https off
	storage file_system %[1]q
	log {
		level ERROR
	}
	security {
		identity store dynamodb accounts {
			table %[2]s
			region %[3]s
			endpoint %[4]s
			realm staff
		}
		documents store %[5]s {
			driver dynamodb
			table %[2]s
			region %[3]s
			endpoint %[4]s
			s3_bucket %[6]s
			s3_region %[7]s
			s3_endpoint %[8]s
			s3_expected_bucket_owner %[9]s
			s3_prefix %[10]s
		}
		authentication portal vault {
			enable identity store accounts
			crypto key sign-verify synthetic-file-vault-caddy-signing-key-for-tests-0123456789
			enable documents api
			documents api store %[5]s
			documents api realms staff
			documents api public origin %[11]s
			documents api base path %[12]s
		}
	}
}
%[11]s {
	tls %[13]q %[14]q
	route %[12]s/* {
		authenticate with vault at %[12]s
	}
}
`, filepath.Join(t.TempDir(), "caddy"), db.Table, db.Region, db.Endpoint, storeName,
		bucket.Bucket, bucket.Region, bucket.Endpoint, bucket.ExpectedBucketOwner, prefix, origin, mount, cert, privateKey)
	adapted, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(source), nil)
	if err != nil {
		t.Fatal(err)
	}
	start := func() {
		t.Helper()
		if err := caddy.Load(adapted, true); err != nil {
			t.Fatal("start Caddy File Vault:", err)
		}
	}
	stop := func() {
		t.Helper()
		client.CloseIdleConnections()
		if err := caddy.Stop(); err != nil {
			t.Error("stop Caddy:", err)
		}
	}
	t.Cleanup(stop)
	start()

	login := func(username string) *http.Client {
		t.Helper()
		return loginFileVaultBrowser(t, client, origin, mount, username, password)
	}
	alice, bob := login("alice"), login("bob")
	call := func(browser *http.Client, method, path string, body any, status int) []byte {
		t.Helper()
		var payload []byte
		if body != nil {
			var err error
			payload, err = json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
		}
		data, headers := fileVaultRequest(t, browser, method, origin+mount+"/api/documents"+path, origin, "application/json", payload, status)
		if headers.Get("Cache-Control") != "no-store" {
			t.Fatal("File Vault response was cacheable")
		}
		return data
	}
	bootstrap := func(browser *http.Client, username string) string {
		t.Helper()
		var reply struct {
			PortalID string `json:"portal_id"`
			UserID   string `json:"user_id"`
			Protocol string `json:"protocol"`
		}
		decodeFileVaultResponse(t, call(browser, "GET", "/bootstrap", nil, 200), &reply)
		if reply.UserID != accountIDs[username] || !documents.ValidID(reply.PortalID) || reply.Protocol != documents.Protocol {
			t.Fatal("File Vault did not use the authenticated account and portal IDs")
		}
		return reply.PortalID
	}
	call(client, "GET", "/bootstrap", nil, 401)
	portalID := bootstrap(alice, "alice")
	if bootstrap(bob, "bob") != portalID {
		t.Fatal("accounts resolved different portal identities")
	}
	encode := base64.RawURLEncoding.EncodeToString
	enroll := func(browser *http.Client, username string) documents.Key {
		t.Helper()
		private, err := ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		public := private.PublicKey().Bytes()
		digest := sha256.Sum256(public)
		key := documents.Key{UserID: accountIDs[username], KeyID: encode(digest[:]), PublicKey: encode(public), Vault: &documents.Vault{
			Salt: encode(make([]byte, 32)), Nonce: encode(make([]byte, 12)), Ciphertext: encode(make([]byte, 48)),
		}}
		call(browser, "PUT", "/keys/register", map[string]any{"key": key}, 200)
		return key
	}
	aliceKey, bobKey := enroll(alice, "alice"), enroll(bob, "bob")
	var bobPublic documents.Key
	decodeFileVaultResponse(t, call(alice, "GET", "/key/"+bobKey.UserID+"/lookup", nil, 200), &bobPublic)
	if bobPublic.KeyID != bobKey.KeyID || bobPublic.Vault != nil {
		t.Fatal("recipient lookup did not return only the public key")
	}
	envelope := func(key documents.Key) documents.Envelope {
		return documents.Envelope{KeyID: key.KeyID, EphemeralKey: key.PublicKey, Ciphertext: encode(make([]byte, 48))}
	}
	block, err := aes.NewCipher(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	plaintext := [][]byte{bytes.Repeat([]byte{'z'}, documents.ChunkSize), []byte("synthetic plaintext confined to the client")}
	var sealed [][]byte
	var nonces [][]byte
	size := 0
	for _, part := range plaintext {
		nonce := make([]byte, gcm.NonceSize())
		if _, err := rand.Read(nonce); err != nil {
			t.Fatal(err)
		}
		chunk := gcm.Seal(nil, nonce, part, nil)
		nonces = append(nonces, nonce)
		sealed = append(sealed, chunk)
		size += len(chunk)
	}
	var file documents.File
	decodeFileVaultResponse(t, call(alice, "POST", "/files/allocate", map[string]int{"size": size, "chunks": len(sealed)}, 200), &file)
	if file.Owner != aliceKey.UserID || file.State != "uploading" || !documents.ValidID(file.ID) {
		t.Fatal("unbound file allocation")
	}
	path := "/file/" + file.ID
	manifest := documents.Manifest{Metadata: encode(make([]byte, 32)), Envelope: envelope(aliceKey)}
	call(alice, "PUT", path+"/manifest", map[string]any{"manifest": manifest}, 200)
	call(alice, "POST", path+"/commit", nil, 409)
	for i, chunk := range sealed {
		request := map[string]string{"ciphertext": encode(chunk)}
		put := path + "/chunk/" + strconv.Itoa(i) + "/put"
		call(alice, "PUT", put, request, 200)
		call(alice, "PUT", put, request, 200)
	}
	call(alice, "POST", path+"/commit", nil, 200)
	call(bob, "GET", path+"/fetch", nil, 404)
	share := path + "/share/" + bobKey.UserID
	call(alice, "PUT", share+"/put", map[string]any{"envelope": envelope(bobKey)}, 200)
	var list documents.Page
	decodeFileVaultResponse(t, call(bob, "GET", "/files", nil, 200), &list)
	if len(list.Files) != 1 || list.Files[0].ID != file.ID || list.Files[0].Envelope != nil {
		t.Fatal("list did not expose the shared file's summary")
	}
	var shared documents.File
	decodeFileVaultResponse(t, call(bob, "GET", path+"/fetch", nil, 200), &shared)
	if shared.Envelope == nil || shared.Envelope.KeyID != bobKey.KeyID || shared.Owner != aliceKey.UserID {
		t.Fatal("file descriptor did not expose the recipient's envelope")
	}

	stop()
	start()
	call(alice, "GET", "/bootstrap", nil, 401)
	alice, bob = login("alice"), login("bob")
	if bootstrap(alice, "alice") != portalID {
		t.Fatal("restart changed the vault encryption domain")
	}
	for i, original := range plaintext {
		var response struct{ Ciphertext string }
		decodeFileVaultResponse(t, call(bob, "GET", path+"/chunk/"+strconv.Itoa(i)+"/fetch", nil, 200), &response)
		data, err := base64.RawURLEncoding.DecodeString(response.Ciphertext)
		if err != nil {
			t.Fatal(err)
		}
		cleartext, err := gcm.Open(nil, nonces[i], data, nil)
		if err != nil || !bytes.Equal(cleartext, original) {
			t.Fatal("retrieved ciphertext could not be opened by the client", err)
		}
	}
	objects := bucket.Objects()
	if len(objects) != len(sealed) {
		t.Fatalf("S3 stored %d objects, want %d", len(objects), len(sealed))
	}
	for _, item := range objects {
		if !item.Latest || item.Retired || !strings.HasPrefix(item.Key, prefix+"/vault/"+portalID+"/files/"+file.ID+"/") ||
			(!bytes.Equal(item.Ciphertext, sealed[0]) && !bytes.Equal(item.Ciphertext, sealed[1])) {
			t.Fatal("S3 contained unexpected object bytes or metadata")
		}
	}
	call(alice, "DELETE", share+"/delete", nil, 200)
	call(bob, "GET", path+"/chunk/0/fetch", nil, 404)
	call(alice, "DELETE", path+"/delete", nil, 200)
	call(alice, "GET", path+"/fetch", nil, 404)
	cleaner, err := documentsstore.New(t.Context(), documentsstore.Config{Name: storeName, DynamoDB: db, S3: documentsstore.S3Config{
		Bucket: bucket.Bucket, Endpoint: bucket.Endpoint, Region: bucket.Region, ExpectedBucketOwner: bucket.ExpectedBucketOwner, Prefix: prefix,
	}}, documents.Config{Store: storeName, PublicOrigin: origin, BasePath: mount, Realms: []string{"staff"}}, "vault")
	if err != nil {
		t.Fatal(err)
	}
	defer cleaner.Close()
	if err := cleaner.Sweep(t.Context(), 16); err != nil {
		t.Fatal("retire ciphertext:", err)
	}
	objects = bucket.Objects()
	if len(objects) != len(sealed) {
		t.Fatalf("expected one durable marker per chunk, got %d objects", len(objects))
	}
	for _, item := range objects {
		if !item.Latest || !item.Retired || len(item.Ciphertext) != 0 {
			t.Fatal("retirement retained an S3 ciphertext version")
		}
	}
}

func loginFileVaultBrowser(t *testing.T, base *http.Client, origin, mount, username, password string) *http.Client {
	t.Helper()
	browser := *base
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	browser.Jar = jar
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	form := "application/x-www-form-urlencoded"
	_, headers := fileVaultRequest(t, &browser, "POST", origin+mount+"/login?redirect_url=", origin, form,
		[]byte(url.Values{"username": {username}, "realm": {"staff"}}.Encode()), 303)
	sandbox := headers.Get("Location")
	if !strings.HasPrefix(sandbox, origin+mount+"/sandbox/") {
		t.Fatal("login redirected outside the portal sandbox")
	}
	fileVaultRequest(t, &browser, "POST", sandbox, origin, form, []byte(url.Values{"secret": {password}}.Encode()), 303)
	fileVaultRequest(t, &browser, "GET", sandbox, origin, "", nil, 303)
	return &browser
}

func fileVaultRequest(t *testing.T, client *http.Client, method, target, origin, media string, data []byte, status int) ([]byte, http.Header) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, target, bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", origin)
	if len(data) != 0 {
		req.Header.Set("Content-Type", media)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal("HTTPS request failed:", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil || resp.TLS == nil || len(resp.TLS.VerifiedChains) == 0 || len(body) == 2<<20 {
		t.Fatal("response did not arrive over verified TLS within the size limit")
	}
	if resp.StatusCode != status {
		t.Fatalf("%s %s returned %d, want %d", method, req.URL.Path, resp.StatusCode, status)
	}
	return body, resp.Header
}

func decodeFileVaultResponse(t *testing.T, data []byte, target any) {
	t.Helper()
	if err := json.Unmarshal(data, target); err != nil {
		t.Fatal(err)
	}
}
