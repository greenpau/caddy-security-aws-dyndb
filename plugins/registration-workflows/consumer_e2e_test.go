package registrationworkflows_test

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	_ "github.com/caddyserver/caddy/v2/modules/standard"
	"github.com/golang-jwt/jwt/v5"
	"github.com/greenpau/caddy-security-aws-dyndb/internal/testdynamo"
	identityadapter "github.com/greenpau/caddy-security-aws-dyndb/plugins/identity-stores"
	_ "github.com/greenpau/caddy-security-aws-dyndb/plugins/messaging"
	registrationadapter "github.com/greenpau/caddy-security-aws-dyndb/plugins/registration-workflows"
	"github.com/greenpau/go-authcrunch-aws-dyndb/identitystore"
	"github.com/greenpau/go-authcrunch-aws-dyndb/messaging"
	"github.com/greenpau/go-authcrunch-aws-dyndb/registration"
	"github.com/greenpau/go-authcrunch/pkg/authclient"
)

func TestE2EDynamoDBCaddyRegistrationAndLogin(t *testing.T) {
	const mount = "/tenant/auth"
	const signingKey = "synthetic-caddy-registration-signing-key-0123456789"
	const password = "Synthetic Caddy registration password 26!"
	db := testdynamo.Config(t)
	addr, cert, key, transport := tlsFixture(t)
	base := "https://" + addr
	queue, err := messaging.New(t.Context(), &messaging.Config{Name: "mail", DynamoDB: db})
	if err != nil {
		t.Fatal("open independent queue consumer", err)
	}
	t.Cleanup(func() { _ = queue.Close() })
	accountsConfig := identitystore.Config{Name: "accounts", Realm: "staff", DynamoDB: db}
	storeModule := &identityadapter.Module{Config: accountsConfig}
	opened, err := storeModule.NewIdentityStore(t.Context())
	if err != nil {
		t.Fatal("open independent account consumer", err)
	}
	accounts := opened.(*identitystore.Store)
	t.Cleanup(func() { _ = accounts.Close() })
	expectedAccounts, err := storeModule.IdentityStoreConfig()
	if err != nil {
		t.Fatal(err)
	}
	actualAccounts, err := accounts.ExternalConfig()
	if err != nil || *actualAccounts != *expectedAccounts {
		t.Fatal("runtime identity descriptor differs from Caddy declaration", err)
	}

	registryModule := &registrationadapter.Module{Config: registration.Config{
		Name: "signup", Realm: "staff", IdentityStore: "accounts", EmailProvider: "mail",
		DynamoDB: db, PublicOrigin: base, BasePath: mount,
	}}
	mismatched := *registryModule
	mismatched.EmailProvider = "another-outbox"
	if flow, err := mismatched.NewRegistrationWorkflow(t.Context(), accounts, queue); flow != nil || !errors.Is(err, registration.ErrInvalid) {
		t.Fatal("factory accepted an outbox outside its selected binding", err)
	}
	expectedWorkflow, err := registryModule.RegistrationWorkflowConfig()
	if err != nil {
		t.Fatal(err)
	}
	openedWorkflow, err := registryModule.NewRegistrationWorkflow(t.Context(), accounts, queue)
	if err != nil {
		t.Fatal("open independent registration consumer", err)
	}
	workflow := openedWorkflow.(*registration.Workflow)
	actualWorkflow, err := workflow.ExternalConfig()
	if err != nil || *actualWorkflow != *expectedWorkflow {
		t.Fatal("runtime registration descriptor differs from Caddy declaration", err)
	}
	if err := workflow.Close(); err != nil {
		t.Fatal("close borrowed registration", err)
	}
	if err := queue.CheckReady(t.Context()); err != nil {
		t.Fatal("closing registration closed its selected outbox", err)
	}
	if !accounts.Configured() {
		t.Fatal("closing registration closed its selected identity store")
	}

	dynamoBlock := fmt.Sprintf("table %s\nregion %s\nendpoint %s\n", db.Table, db.Region, db.Endpoint)
	source := fmt.Sprintf(`{
	admin off
	auto_https off
	persist_config off
	storage file_system {
		root %q
	}
	security {
		identity store dynamodb accounts {
			realm staff
			%s
		}
		messaging dynamodb provider mail {
			%s
		}
		user registration dynamodb signup {
			identity_store accounts
			realm staff
			email_provider mail
			public_origin %s
			base_path %s
			%s
		}
		authentication portal portal {
			enable identity store accounts
			enable user registration signup
			crypto key sign-verify %s
		}
	}
}
%s {
	tls %q %q
	route %s/* {
		authenticate with portal at %s
	}
}
`, t.TempDir(), dynamoBlock, dynamoBlock, base, mount, dynamoBlock, signingKey, base, cert, key, mount, mount)

	adaptSource := func(text string) []byte {
		t.Helper()
		adapted, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(text), nil)
		if err != nil {
			t.Fatal("Caddyfile adaptation", err)
		}
		return adapted
	}
	t.Cleanup(func() {
		if err := caddy.Stop(); err != nil {
			t.Error("stop Caddy", err)
		}
	})
	badMount := strings.Replace(source, "authenticate with portal at "+mount, "authenticate with portal at /wrong", 1)
	if err := caddy.Load(adaptSource(badMount), true); err == nil || !strings.Contains(err.Error(), "registration workflow") {
		t.Fatal("Caddy accepted mismatched registration mount", err)
	}
	if err := caddy.Load(adaptSource(source), true); err != nil {
		t.Fatal("start Caddy with DynamoDB modules", err)
	}

	browser := &http.Client{
		Transport: transport, Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	browser.Jar, err = cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, target string, values url.Values) (int, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, target, strings.NewReader(values.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Origin", base)
		}
		resp, err := browser.Do(req)
		if err != nil {
			t.Fatal("Caddy TLS request", err)
		}
		defer resp.Body.Close()
		if _, err := io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20)); err != nil {
			t.Fatal("read Caddy response", err)
		}
		return resp.StatusCode, resp.Header.Get("Location")
	}
	start := base + mount + "/register/staff"
	if status, _ := request(http.MethodGet, start, nil); status != http.StatusOK {
		t.Fatal("Caddy registration form status", status)
	}
	if status, _ := request(http.MethodPost, start, url.Values{
		"registrant": {"alice"}, "registrant_password": {password}, "registrant_email": {"alice@example.test"},
	}); status != http.StatusOK {
		t.Fatal("Caddy registration submit status", status)
	}
	if _, err := accounts.FetchUserData("alice", "alice@example.test"); !errors.Is(err, identitystore.ErrDenied) {
		t.Fatal("account was available before mailbox verification", err)
	}
	mail, err := queue.Claim(t.Context())
	if err != nil || !slices.Equal(mail.Recipients, []string{"alice@example.test"}) {
		t.Fatal("Caddy did not queue a confirmation for the selected recipient", err)
	}
	body, err := io.ReadAll(quotedprintable.NewReader(strings.NewReader(mail.Body)))
	if err != nil {
		t.Fatal("decode queued message", err)
	}
	link := regexp.MustCompile(`href="([^"]+)"`).FindStringSubmatch(string(body))
	code := regexp.MustCompile(`<code>([A-Za-z0-9]{6,8})</code>`).FindStringSubmatch(string(body))
	if len(link) != 2 || !strings.HasPrefix(link[1], start+"/ack/") || len(code) != 2 {
		t.Fatal("queued confirmation did not use the selected Caddy origin and path")
	}
	if err := queue.Acknowledge(t.Context(), mail.ID, mail.Lease); err != nil {
		t.Fatal("acknowledge queued email", err)
	}
	if status, location := request(http.MethodPost, link[1], url.Values{"registration_code": {code[1]}}); status != http.StatusSeeOther ||
		!strings.HasPrefix(location, base+mount+"/login") {
		t.Fatal("Caddy did not confirm and redirect to portal login", status)
	}
	if status, _ := request(http.MethodPost, link[1], url.Values{"registration_code": {code[1]}}); status != http.StatusOK {
		t.Fatal("confirmation replay did not return the portal denial page", status)
	}
	account, err := accounts.FetchUserData("alice", "alice@example.test")
	if err != nil {
		t.Fatal("confirmed account", err)
	}

	native, err := authclient.NewClient(&authclient.Config{
		BaseURL: base + mount, Realm: "staff", Username: "alice", Password: password,
	}, authclient.Options{HTTPClient: browser})
	if err != nil {
		t.Fatal("native Caddy login client", err)
	}
	credential, err := native.Authenticate(t.Context())
	if err != nil {
		t.Fatal("newly enrolled account could not authenticate through Caddy", err)
	}
	token, err := jwt.Parse(credential.AccessToken, func(*jwt.Token) (any, error) { return []byte(signingKey), nil },
		jwt.WithValidMethods([]string{"HS512"}), jwt.WithExpirationRequired())
	if err != nil || !token.Valid {
		t.Fatal("verify Caddy access token", err)
	}
	claims := token.Claims.(jwt.MapClaims)
	if claims["id"] != account["id"] || claims["sub"] != "alice" || claims["origin"] != "staff" {
		t.Fatal("signed credentials did not represent the confirmed account")
	}
	if err := accounts.DisableUser("alice", "alice@example.test"); err != nil {
		t.Fatal("disable enrolled account through a different handle", err)
	}
	if _, err := native.Authenticate(t.Context()); err == nil {
		t.Fatal("Caddy did not observe external account revocation")
	}
}

func tlsFixture(t *testing.T) (string, string, string, *http.Transport) {
	t.Helper()
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := probe.Addr().String()
	if err := probe.Close(); err != nil {
		t.Fatal(err)
	}

	seed := httptest.NewTLSServer(nil)
	defer seed.Close()
	tlsKey, err := x509.MarshalPKCS8PrivateKey(seed.TLS.Certificates[0].PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "caddy.pem"), filepath.Join(dir, "caddy-key.pem")
	if err := os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: seed.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: tlsKey}), 0600); err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(seed.Certificate())
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	t.Cleanup(transport.CloseIdleConnections)
	return address, cert, key, transport
}
