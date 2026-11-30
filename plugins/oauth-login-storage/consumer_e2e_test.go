package oauthloginstorage_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	_ "unsafe" // Replace the roots only in the isolated Caddy test child.

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	_ "github.com/caddyserver/caddy/v2/modules/standard"
	"github.com/golang-jwt/jwt/v5"
	"github.com/greenpau/caddy-security-aws-dyndb/internal/testdynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch/pkg/idp/oauth"
)

// The Caddy host constructs its own upstream HTTP clients. Match the upstream
// host's test fixture by installing private roots only in the test child.
// This avoids changes to machine trust and keeps upstream TLS verification on.
//
//go:linkname oauthTestSystemRoots crypto/x509.systemRoots
var oauthTestSystemRoots *x509.CertPool

const oauthTestChild = "CADDY_DYNAMODB_OAUTH_TEST_CHILD"

func TestCaddyDynamoDBOAuthAcrossRestart(t *testing.T) {
	if os.Getenv("DYNAMODB_TEST_ENDPOINT") == "" {
		t.Skip("DYNAMODB_TEST_ENDPOINT is required for DynamoDB Local")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	run := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestCaddyDynamoDBOAuthChild$", "-test.v", "-test.timeout=40s")
	run.Env = append(os.Environ(), oauthTestChild+"=1")
	run.WaitDelay = 3 * time.Second
	if out, err := run.CombinedOutput(); err != nil {
		t.Fatalf("isolated Caddy OAuth journey failed: %v\n%s", err, out)
	}
}

const (
	oauthFixtureClient = "fixture-client"
	oauthFixtureSecret = "synthetic-oauth-client-secret"
	oauthFixtureCode   = "synthetic-single-use-authorization-code"
)

func oauthFixtureUpstream(t *testing.T, callback string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewUnstartedServer(nil)
	origin := "https://" + upstream.Listener.Addr().String()
	exchanges := new(atomic.Int32)
	var mu sync.Mutex
	var pending url.Values
	upstream.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		send := func(value any) {
			if err := json.NewEncoder(w).Encode(value); err != nil {
				t.Error("write synthetic OAuth response:", err)
			}
		}
		switch r.URL.Path {
		case "/metadata":
			send(map[string]string{"issuer": origin, "authorization_endpoint": origin + "/authorize", "token_endpoint": origin + "/token", "jwks_uri": origin + "/keys"})
		case "/keys":
			send(map[string]any{"keys": []map[string]string{{
				"kty": "OKP", "crv": "Ed25519", "kid": "issuer", "alg": "EdDSA", "use": "sig",
				"x": base64.RawURLEncoding.EncodeToString(public),
			}}})
		case "/authorize":
			query := r.URL.Query()
			if r.Method != http.MethodGet || query.Get("client_id") != oauthFixtureClient || query.Get("redirect_uri") != callback ||
				query.Get("state") == "" || query.Get("nonce") == "" || query.Get("code_challenge") == "" ||
				query.Get("code_challenge_method") != "S256" {
				http.Error(w, "invalid initiation", http.StatusBadRequest)
				return
			}
			mu.Lock()
			pending = query
			mu.Unlock()
			http.Redirect(w, r, callback+"?"+url.Values{"state": {query.Get("state")}, "code": {oauthFixtureCode}}.Encode(), http.StatusFound)
		case "/token":
			exchanges.Add(1)
			if r.Method != http.MethodPost || r.ParseForm() != nil {
				http.Error(w, "invalid exchange request", http.StatusBadRequest)
				return
			}
			challenge := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
			mu.Lock()
			query := pending
			pending = nil
			mu.Unlock()
			if query == nil || r.Form.Get("state") != query.Get("state") || r.Form.Get("code") != oauthFixtureCode ||
				r.Form.Get("redirect_uri") != callback || r.Form.Get("client_id") != oauthFixtureClient ||
				r.Form.Get("client_secret") != oauthFixtureSecret ||
				base64.RawURLEncoding.EncodeToString(challenge[:]) != query.Get("code_challenge") {
				http.Error(w, "invalid exchange evidence", http.StatusBadRequest)
				return
			}
			token := jwt.NewWithClaims(jwt.SigningMethodEdDSA, jwt.MapClaims{
				"iss": origin, "aud": oauthFixtureClient, "sub": "upstream-user", "email": "upstream@example.test",
				"name": "Upstream User", "roles": []string{"authp/user"}, "nonce": query.Get("nonce"),
				"exp": time.Now().Add(time.Hour).Unix(),
			})
			token.Header["kid"] = "issuer"
			signed, err := token.SignedString(private)
			if err != nil {
				http.Error(w, "could not sign fixture token", http.StatusInternalServerError)
				return
			}
			send(map[string]string{"id_token": signed, "access_token": "synthetic-upstream-access", "token_type": "Bearer"})
		default:
			http.NotFound(w, r)
		}
	})
	upstream.StartTLS()
	t.Cleanup(upstream.Close)
	return upstream, exchanges
}

func TestCaddyDynamoDBOAuthChild(t *testing.T) {
	if os.Getenv(oauthTestChild) != "1" {
		t.Skip("OAuth Caddy runtime executes in an isolated test child")
	}
	db := testdynamo.Config(t)
	const store = "pending"
	const signing = "synthetic-caddy-aws-dynamodb-oauth-signing-key-0123456789"
	work := t.TempDir()
	portalTLS := httptest.NewTLSServer(nil)
	origin := portalTLS.URL
	portalCertificate := portalTLS.Certificate()
	private, err := x509.MarshalPKCS8PrivateKey(portalTLS.TLS.Certificates[0].PrivateKey)
	portalTLS.Close()
	if err != nil {
		t.Fatal("prepare test portal key:", err)
	}
	certPath, keyPath := filepath.Join(work, "portal.pem"), filepath.Join(work, "portal-key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: portalCertificate.Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}), 0600); err != nil {
		t.Fatal(err)
	}
	callback := origin + "/auth/oauth2/upstream/authorization-code-callback"
	upstream, exchanges := oauthFixtureUpstream(t, callback)
	roots := x509.NewCertPool()
	roots.AddCert(portalCertificate)
	roots.AddCert(upstream.Certificate())
	if _, err := x509.SystemCertPool(); err != nil {
		t.Fatal("initialize isolated root pool:", err)
	}
	oauthTestSystemRoots = roots
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{
		Jar: jar, Transport: transport, Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	source := fmt.Sprintf(`{
	admin off
	persist_config off
	auto_https off
	storage file_system %[1]q
	log {
		level ERROR
	}
	security {
		oauth login store dynamodb %[2]s {
			table %[3]s
			region %[4]s
			endpoint %[5]s
			capacity 2
		}
		oauth identity provider identity {
			realm upstream
			driver generic
			client_id %[6]s
			client_secret %[7]s
			base_auth_url %[8]s
			metadata_url %[8]s/metadata
			scopes openid profile email
			login store %[2]s namespace cluster
		}
		authentication portal login {
			enable identity provider identity
			cookie path /
			crypto key sign-verify %[9]s
		}
		authorization policy verified {
			crypto key verify %[9]s
			validate bearer header
			allow roles authp/user
			disable auth redirect
		}
	}
}
%[10]s {
	tls %[11]q %[12]q
	route /auth/* {
		authenticate with login at /auth
	}
	route /protected {
		authorize with verified
		respond "verified identity" 200
	}
}
`, filepath.Join(work, "caddy"), store, db.Table, db.Region, db.Endpoint, oauthFixtureClient, oauthFixtureSecret,
		upstream.URL, signing, origin, certPath, keyPath)
	adapted, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(source), nil)
	if err != nil {
		t.Fatal("adapt OAuth Caddyfile:", err)
	}
	start := func() {
		t.Helper()
		if err := caddy.Load(adapted, true); err != nil {
			t.Fatal("start Caddy with selected OAuth storage:", err)
		}
	}
	stop := func() {
		t.Helper()
		client.CloseIdleConnections()
		if err := caddy.Stop(); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(stop)
	start()
	get := func(browser *http.Client, stage, target string, headers http.Header, want int) http.Header {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
		if err != nil {
			t.Fatal("construct OAuth fixture request")
		}
		for name, values := range headers {
			req.Header[name] = values
		}
		resp, err := browser.Do(req)
		if err != nil {
			t.Fatalf("%s failed over verified TLS", stage)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
		if err != nil || len(body) > 1<<20 || resp.TLS == nil || len(resp.TLS.VerifiedChains) == 0 {
			t.Fatalf("%s lacked bounded, verified TLS", stage)
		}
		if resp.StatusCode != want {
			t.Fatalf("%s returned HTTP %d, want %d", stage, resp.StatusCode, want)
		}
		if stage == "protected resource" && string(body) != "verified identity" {
			t.Fatal("the signed Caddy credential did not reach the protected route")
		}
		return resp.Header.Clone()
	}
	initiation := get(client, "login initiation", origin+"/auth/oauth2/upstream", nil, http.StatusFound)
	if initiation.Get("Cache-Control") != "no-store" {
		t.Fatal("OAuth initiation can be cached")
	}
	authorization, err := url.Parse(initiation.Get("Location"))
	if err != nil || authorization.Scheme != "https" || authorization.Host != upstream.Listener.Addr().String() ||
		authorization.Path != "/authorize" || authorization.Query().Get("redirect_uri") != callback {
		t.Fatal("OAuth initiation did not bind the configured upstream and callback")
	}
	clientDB, err := dynamo.Open(t.Context(), db)
	if err != nil {
		t.Fatal("open independent DynamoDB observer:", err)
	}
	scope, err := clientDB.Scope("oauth-login", store)
	if err != nil {
		t.Fatal(err)
	}
	pending, _, err := scope.Query(t.Context(), "record", "", "", 2)
	if err != nil || len(pending) != 1 {
		t.Fatal("Caddy did not publish one pending record to the selected DynamoDB store:", err)
	}
	var evidence struct {
		Payload oauth.LoginTransaction `json:"payload"`
	}
	if err := pending[0].Decode(&evidence); err != nil {
		t.Fatal("could not read persisted OAuth initiation:", err)
	}
	callbackURL, _ := url.Parse(callback)
	var browserCookie *http.Cookie
	for _, cookie := range client.Jar.Cookies(callbackURL) {
		if cookie.Name == "AUTHP_SESSION_ID" {
			browserCookie = cookie
			break
		}
	}
	if browserCookie == nil || evidence.Payload.Binding.Browser != sha256.Sum256([]byte(browserCookie.Value)) ||
		evidence.Payload.State != authorization.Query().Get("state") || evidence.Payload.Binding.Callback != callback ||
		evidence.Payload.Nonce != authorization.Query().Get("nonce") || evidence.Payload.Claim != "" {
		t.Fatal("persisted flow did not bind its browser, state, nonce, and callback")
	}
	destination := get(client, "upstream authorization", authorization.String(), nil, http.StatusFound).Get("Location")
	returned, err := url.Parse(destination)
	if err != nil || returned.Scheme+"://"+returned.Host+returned.Path != callback ||
		returned.Query().Get("state") != evidence.Payload.State {
		t.Fatal("upstream redirected outside the registered callback")
	}

	stop()
	start()
	success := get(client, "callback after restart", destination, nil, http.StatusSeeOther)
	if success.Get("Cache-Control") != "no-store" || exchanges.Load() != 1 {
		t.Fatal("Caddy did not consume exactly one durable OAuth transaction")
	}
	var access string
	for _, cookie := range (&http.Response{Header: success}).Cookies() {
		if cookie.Name == "AUTHP_ACCESS_TOKEN" && cookie.Value != "" && cookie.MaxAge >= 0 {
			if !cookie.Secure || !cookie.HttpOnly {
				t.Fatal("OAuth access credential lost cookie protection")
			}
			access = cookie.Value
		}
	}
	verified, err := jwt.Parse(access, func(*jwt.Token) (any, error) { return []byte(signing), nil }, jwt.WithValidMethods([]string{"HS512"}))
	if err != nil || !verified.Valid || verified.Claims.(jwt.MapClaims)["email"] != "upstream@example.test" {
		t.Fatal("callback did not issue Caddy's signed credential for the verified upstream identity")
	}
	get(client, "protected resource", origin+"/protected", http.Header{"Authorization": {"Bearer " + access}}, http.StatusOK)
	if _, err := scope.Get(t.Context(), pending[0].Key, new(json.RawMessage)); !errors.Is(err, dynamo.ErrNotFound) {
		t.Fatal("completed login was still present in the selected store:", err)
	}
	replayer := *client
	replayer.Jar = nil
	denied := get(&replayer, "spent callback", destination, http.Header{"Cookie": {browserCookie.String()}}, http.StatusUnauthorized)
	if exchanges.Load() != 1 || denied.Get("Location") != "" {
		t.Fatal("spent callback reached the issuer or redirected")
	}
	for _, cookie := range (&http.Response{Header: denied}).Cookies() {
		if cookie.Name == "AUTHP_ACCESS_TOKEN" && cookie.Value != "" && cookie.MaxAge >= 0 {
			t.Fatal("rejected callback published another access credential")
		}
	}
}
