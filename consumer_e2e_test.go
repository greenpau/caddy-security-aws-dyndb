package dynamodb

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	_ "github.com/caddyserver/caddy/v2/modules/standard"
	"github.com/golang-jwt/jwt/v5"
	_ "github.com/greenpau/caddy-security"
	"github.com/greenpau/caddy-security-aws-dyndb/internal/testdynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/secrets"
	"github.com/spf13/cobra"
)

func TestE2ECaddySecretAndAPIKeyLifecycle(t *testing.T) {
	db := testdynamo.Config(t)
	run := func(input string, args ...string) (string, error) {
		cmd := &cobra.Command{Use: "security-dynamodb", SilenceErrors: true}
		setupCommand(cmd)
		cmd.SetArgs(append([]string{"--table", db.Table, "--endpoint", db.Endpoint, "--region", db.Region}, args...))
		cmd.SetIn(strings.NewReader(input))
		output := new(bytes.Buffer)
		cmd.SetOut(output)
		cmd.SetErr(output)
		err := cmd.ExecuteContext(t.Context())
		return strings.TrimSuffix(output.String(), "\n"), err
	}
	signingA := "synthetic-caddy-dynamodb-first-signing-key-0123456789"
	signingB := "synthetic-caddy-dynamodb-other-signing-key-0123456789"
	account := []string{"--name", "accounts", "--realm", "staff", "--username", "alice", "--email", "alice@example.test"}
	if out, err := run("synthetic-identity-password\n", append([]string{"identity", "create", "--roles", "authp/user"}, account...)...); err != nil || out != "" {
		t.Fatalf("create identity: %v", err)
	}
	if out, err := run("", append([]string{"identity", "recover-lock", "--fenced"}, account...)...); err != nil || out != "" {
		t.Fatalf("verify recovery command for unlocked identity: %v", err)
	}
	put := func(value string) {
		t.Helper()
		if out, err := run(value, "secret", "put", "--name", "signing", "--record", "access"); err != nil || out != "" {
			t.Fatalf("write secret: %v", err)
		}
	}
	put(fmt.Sprintf(`{"key":%q}`, signingA))
	key, err := run("", "api-key", "issue", "--name", "keys", "--realm", "staff",
		"--subject", "alice", "--email", "alice@example.test", "--roles", "authp/user")
	if err != nil || len(key) != 43 {
		t.Fatalf("issue key: %v", err)
	}

	origin, certPath, keyPath, client := newCaddyTLS(t)
	source := fmt.Sprintf(`{
 admin off
 persist_config off
 auto_https off
 security {
  secrets dynamodb signing {
   table %[1]s
   region %[2]s
   endpoint %[3]s
   record access
  }
  credential authenticator dynamodb keys {
   table %[1]s
   region %[2]s
   endpoint %[3]s
   realm staff
  }
  authorization policy api {
   crypto key verify secrets:signing:key
   with api key auth portal keys realm staff
   validate bearer header
   allow roles authp/user
   disable auth redirect
   enable strip token
  }
 }
}
%[4]s {
 tls %[5]q %[6]q
 route /protected {
  authorize with api
  respond "allowed"
 }
}
`, db.Table, db.Region, db.Endpoint, origin, certPath, keyPath)
	adapted, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(source), nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(adapted), key) || strings.Contains(string(adapted), signingA) {
		t.Fatal("adaptation persisted provisioning data")
	}
	if err := caddy.Load(adapted, true); err != nil {
		t.Fatal("load Caddy:", err)
	}
	t.Cleanup(func() {
		if err := caddy.Stop(); err != nil {
			t.Error(err)
		}
	})
	check := func(header, value, realm string, expected int) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, origin+"/protected", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set(header, value)
		if realm != "" {
			req.Header.Set("X-Auth-Realm", realm)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal("request failed:", err)
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		if resp.StatusCode != expected {
			t.Fatalf("HTTP status %d, want %d", resp.StatusCode, expected)
		}
	}
	sign := func(secret string) string {
		t.Helper()
		now := time.Now()
		token, err := jwt.NewWithClaims(jwt.SigningMethodHS512, jwt.MapClaims{
			"sub": "test-account", "exp": now.Add(time.Minute).Unix(), "iat": now.Unix(), "roles": []string{"authp/user"},
		}).SignedString([]byte(secret))
		if err != nil {
			t.Fatal(err)
		}
		return "Bearer " + token
	}
	previous, current := sign(signingA), sign(signingB)
	check("X-API-Key", key, "staff", 200)
	check("X-API-Key", key, "other", 401)
	check("Authorization", previous, "", 200)
	for _, invalid := range []string{
		"{\"key\":\"synthetic-private-fixture\\ud800\"}",
		"{\"key\":\"synthetic-private-fixture\",\"\\u006bey\":\"replacement\"}",
	} {
		out, err := run(invalid, "secret", "put", "--name", "signing", "--record", "access")
		if err == nil || out != "" || strings.Contains(err.Error(), "synthetic-private-fixture") {
			t.Fatal("invalid private input was accepted or reported")
		}
	}
	if err := caddy.Load(adapted, true); err != nil {
		t.Fatal("ambiguous input altered stored configuration:", err)
	}
	check("Authorization", previous, "", 200)
	storage, err := dynamo.Open(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	scope, err := storage.Scope("secrets", "records")
	if err != nil {
		t.Fatal(err)
	}
	quota := dynamo.Key{Partition: "metadata", ID: "count"}
	var count int
	version, err := scope.Get(t.Context(), quota, &count)
	if err != nil || count != 1 {
		t.Fatal("unexpected provisioned secret count", err)
	}
	if err := scope.Commit(t.Context(), dynamo.Mutation{Key: quota, Version: version, Delete: true}); err != nil {
		t.Fatal(err)
	}
	if out, err := run(`{"key":"synthetic-candidate-value"}`, "secret", "put", "--name", "candidate", "--record", "candidate"); out != "" || !errors.Is(err, secrets.ErrUnavailable) {
		t.Fatal("operator command accepted a new secret against missing quota", err)
	}
	if err := caddy.Load(adapted, true); err != nil {
		t.Fatal("missing quota interfered with reading the existing secret:", err)
	}
	check("Authorization", previous, "", 200)
	if err := scope.Commit(t.Context(), dynamo.Mutation{Key: quota, Value: count}); err != nil {
		t.Fatal("rejected provisioning unexpectedly wrote quota data", err)
	}
	put(fmt.Sprintf(`{"key":%q}`, signingB))
	check("Authorization", previous, "", 200)
	check("Authorization", current, "", 401)
	if err := caddy.Load(adapted, true); err != nil {
		t.Fatal("reload Caddy:", err)
	}
	check("Authorization", previous, "", 401)
	check("Authorization", current, "", 200)
	check("X-API-Key", key, "staff", 200)
	put(`{"key":null}`)
	if err := caddy.Load(adapted, true); err == nil {
		t.Fatal("accepted missing string signing key")
	}
	check("Authorization", current, "", 200)
	if out, err := run(key, "api-key", "revoke", "--name", "keys", "--realm", "staff"); err != nil || out != "" {
		t.Fatalf("revoke key: %v", err)
	}
	check("X-API-Key", key, "staff", 401)
}

func newCaddyTLS(t *testing.T) (string, string, string, *http.Client) {
	t.Helper()
	socket, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := socket.Addr().(*net.TCPAddr).Port
	if err := socket.Close(); err != nil {
		t.Fatal(err)
	}
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	certificate, err := x509.CreateCertificate(rand.Reader, template, template, &private.PublicKey, private)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath := filepath.Join(dir, "certificate.pem")
	keyPath := filepath.Join(dir, "key.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate})
	if err := os.WriteFile(certPath, certPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600); err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(certPEM) {
		t.Fatal("could not trust fixture certificate")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	t.Cleanup(transport.CloseIdleConnections)
	return "https://127.0.0.1:" + strconv.Itoa(port), certPath, keyPath, &http.Client{Transport: transport, Timeout: 5 * time.Second}
}
