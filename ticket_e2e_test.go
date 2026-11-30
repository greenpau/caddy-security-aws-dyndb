package dynamodb

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/golang-jwt/jwt/v5"
	"github.com/greenpau/caddy-security-aws-dyndb/internal/testdynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/ticket"
	"github.com/greenpau/go-authcrunch/pkg/idp"
)

func TestE2ECaddyTicketIssuerAndCallback(t *testing.T) {
	db := testdynamo.Config(t)
	origin, certPath, keyPath, client := newCaddyTLS(t)
	const signingKey = "synthetic-caddy-ticket-signing-key-0123456789"
	var provider *ticket.Provider
	issuer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		username, password, ok := r.BasicAuth()
		if !ok || username != "alice" || password != "example-issuer-password" {
			http.Error(w, "denied", http.StatusUnauthorized)
			return
		}
		callback := provider.CallbackURL()
		values := r.URL.Query()
		if r.URL.Path != "/login" || values.Get("callback") != callback {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		issued, err := provider.Issue(r.Context(), values.Get("request"), &idp.LoginIdentity{
			Subject: "alice", Email: "alice@example.test", Roles: []string{"authp/user"},
		})
		if err != nil {
			http.Error(w, "denied", http.StatusUnauthorized)
			return
		}
		redirect := url.Values{"state": {values.Get("request")}, "ticket": {issued}}.Encode()
		http.Redirect(w, r, callback+"?"+redirect, http.StatusSeeOther)
	}))
	defer issuer.Close()

	cfg := &ticket.Config{
		DynamoDB: db, Name: "tickets", Realm: "application",
		PublicOrigin: origin, IssuerURL: issuer.URL + "/login",
	}
	var err error
	provider, err = ticket.New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer provider.Close()

	source := caddyTicketConfig(db.Table, db.Region, db.Endpoint, origin, cfg.IssuerURL, certPath, keyPath, signingKey)
	adapted, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(source), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := caddy.Load(adapted, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := caddy.Stop(); err != nil {
			t.Error(err)
		}
	})
	follow := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	client.CheckRedirect = follow
	issuer.Client().CheckRedirect = follow
	request := func(httpClient *http.Client, target string, cookie *http.Cookie, authorized bool, status int) *http.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
		if err != nil {
			t.Fatal("build request")
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		if authorized {
			req.SetBasicAuth("alice", "example-issuer-password")
		}
		response, err := httpClient.Do(req)
		if err != nil {
			t.Fatal("send request")
		}
		_, _ = io.Copy(io.Discard, response.Body)
		response.Body.Close()
		if response.StatusCode != status {
			t.Fatalf("HTTP %d, want %d", response.StatusCode, status)
		}
		return response
	}
	start := request(client, provider.CallbackURL(), nil, false, http.StatusFound)
	var binding *http.Cookie
	for _, cookie := range start.Cookies() {
		if cookie.Name == provider.GetLoginCookieName() {
			binding = cookie
		}
	}
	if binding == nil || !binding.Secure || !binding.HttpOnly {
		t.Fatal("expected secure browser binding")
	}
	issueURL := start.Header.Get("Location")
	request(issuer.Client(), issueURL, nil, false, http.StatusUnauthorized)
	issued := request(issuer.Client(), issueURL, nil, true, http.StatusSeeOther)
	callback := issued.Header.Get("Location")
	request(client, callback, nil, false, http.StatusUnauthorized)
	success := request(client, callback, binding, false, http.StatusSeeOther)
	token := strings.TrimPrefix(success.Header.Get("Authorization"), "Bearer ")
	parsed, err := jwt.Parse(token, func(*jwt.Token) (any, error) { return []byte(signingKey), nil },
		jwt.WithValidMethods([]string{"HS512"}))
	if err != nil || !parsed.Valid || parsed.Claims.(jwt.MapClaims)["sub"] != "alice" {
		t.Fatal("ticket did not issue a valid portal token")
	}
	request(client, callback, binding, false, http.StatusUnauthorized)
}

func caddyTicketConfig(table, region, endpoint, origin, issuer, cert, key, signing string) string {
	return strings.NewReplacer(
		"@TABLE@", table, "@REGION@", region, "@ENDPOINT@", endpoint,
		"@ORIGIN@", origin, "@ISSUER@", issuer, "@CERT@", cert, "@KEY@", key, "@SIGNING@", signing,
	).Replace(`{
 admin off
 persist_config off
 auto_https off
 security {
  identity provider dynamodb tickets {
   table @TABLE@
   region @REGION@
   endpoint @ENDPOINT@
   realm application
   public_origin @ORIGIN@
   issuer_url @ISSUER@
  }
  authentication portal portal {
   enable identity provider tickets
   crypto key sign-verify @SIGNING@
  }
 }
}
@ORIGIN@ {
 tls "@CERT@" "@KEY@"
 route /auth* {
  authenticate with portal
 }
}
`)
}
