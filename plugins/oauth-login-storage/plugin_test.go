package oauthloginstorage_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	security "github.com/greenpau/caddy-security"
	"github.com/greenpau/caddy-security-aws-dyndb/internal/testdynamo"
	companion "github.com/greenpau/caddy-security-aws-dyndb/plugins/oauth-login-storage"
	"github.com/greenpau/caddy-security/pkg/plugin"
	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/oauthlogin"
	"github.com/greenpau/go-authcrunch/pkg/idp/oauth"
)

const loginCaddyfile = `{
	security {
		oauth login store dynamodb "shared logins" {
			table %s
			namespace deployment
			region us-east-1
			endpoint %s
			capacity 2
		}
	}
}`

func loadLoginModule(t *testing.T, table, endpoint string) *companion.DynamoDBOAuthLoginStore {
	t.Helper()
	raw, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(fmt.Sprintf(loginCaddyfile, table, endpoint)), nil)
	if err != nil {
		t.Fatal(err)
	}
	var config caddy.Config
	if err := json.Unmarshal(raw, &config); err != nil {
		t.Fatal(err)
	}
	var app security.App
	if err := json.Unmarshal(config.AppsRaw["security"], &app); err != nil {
		t.Fatal(err)
	}
	ctx, stop := caddy.NewContext(caddy.Context{Context: t.Context()})
	t.Cleanup(stop)
	result, err := ctx.LoadModule(&app, "OAuthLoginStoreConfigs")
	if err != nil {
		t.Fatal(err)
	}
	modules := result.([]any)
	if len(modules) != 1 {
		t.Fatalf("expected one OAuth login module, got %d", len(modules))
	}
	module, ok := modules[0].(*companion.DynamoDBOAuthLoginStore)
	if !ok {
		t.Fatal("configured driver did not select the DynamoDB OAuth login module")
	}
	return module
}

func TestOAuthLoginStoreAdaptAndPreflight(t *testing.T) {
	module := loadLoginModule(t, "logins", "http://127.0.0.1:1")
	if module.Name != "shared logins" || module.DynamoDB.Namespace != "deployment" || module.Capacity != 2 {
		t.Fatalf("incorrectly adapted Caddyfile: %#v", module.Config)
	}
	factory, err := module.PrepareOAuthLoginStore()
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := factory.OAuthLoginStoreConfig()
	if err != nil || metadata.Validate() != nil || metadata.Name != module.Name || metadata.Driver != "dynamodb" {
		t.Fatal("invalid detached factory metadata", err)
	}
	module.DynamoDB.Table = "changed"
	module.Capacity = 7
	expected := metadata
	metadata.ConfigHash = "changed"
	frozen, err := factory.OAuthLoginStoreConfig()
	if err != nil || frozen != expected {
		t.Fatal("factory metadata changed after module or caller mutation", err)
	}
	replacement, err := module.PrepareOAuthLoginStore()
	if err != nil {
		t.Fatal(err)
	}
	changed, err := replacement.OAuthLoginStoreConfig()
	if err != nil || changed.ConfigHash == frozen.ConfigHash {
		t.Fatal("changed settings retained the old digest", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if runtime, err := factory.NewOAuthLoginStore(ctx); runtime != nil || err == nil {
		t.Fatal("failed construction returned a runtime", err)
	}

	invalid := []string{
		`table logins
		 table again`,
		`table logins
		 capacity 0`,
		`table logins
		 extra value`,
		`table logins
		 nested {
		  capacity 2
		 }`,
	}
	for _, directives := range invalid {
		caddyfile := "{\n security {\n oauth login store dynamodb login {\n" + directives + "\n }\n }\n}"
		if _, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(caddyfile), nil); err == nil {
			t.Fatalf("accepted invalid backend directives %q", directives)
		}
	}

	defaults := &companion.DynamoDBOAuthLoginStore{Config: oauthlogin.Config{Name: "login", DynamoDB: dynamo.Config{Table: "logins"}}}
	if err := defaults.Validate(); err != nil {
		t.Fatal(err)
	}
	normal, err := defaults.PrepareOAuthLoginStore()
	if err != nil {
		t.Fatal(err)
	}
	if defaults.Capacity != 0 || defaults.DynamoDB.Timeout != 0 || defaults.DynamoDB.Namespace != "" {
		t.Fatal("preflight mutated the declared config")
	}
	explicit := *defaults
	explicit.Capacity, explicit.DynamoDB.Timeout, explicit.DynamoDB.Namespace = 10000, 5*time.Second, "authcrunch"
	equivalent, err := explicit.PrepareOAuthLoginStore()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []plugin.OAuthLoginStoreFactory{normal, equivalent} {
		if _, err := f.OAuthLoginStoreConfig(); err != nil {
			t.Fatal(err)
		}
	}
	left, _ := normal.OAuthLoginStoreConfig()
	right, _ := equivalent.OAuthLoginStoreConfig()
	if left != right {
		t.Fatal("equivalent normalized settings have different metadata")
	}
}

func TestDynamoLocalOAuthLoginFactory(t *testing.T) {
	db := testdynamo.Config(t)
	module := loadLoginModule(t, db.Table, db.Endpoint)
	factory, err := module.PrepareOAuthLoginStore()
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := factory.OAuthLoginStoreConfig()
	if err != nil {
		t.Fatal(err)
	}
	module.DynamoDB.Table = "wrong-table"
	module.Capacity = 5
	open := func() plugin.OAuthLoginStore {
		t.Helper()
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		store, err := factory.NewOAuthLoginStore(ctx)
		if err != nil {
			t.Fatal("prepared constructor opened the wrong table or scope:", err)
		}
		t.Cleanup(func() { _ = store.(io.Closer).Close() })
		actual, err := store.OAuthLoginStoreConfig()
		if err != nil || metadata != actual {
			t.Fatal("runtime did not attest its prepared config", err)
		}
		return store
	}
	writer, consumer := open(), open()
	now := time.Now().Unix()
	login := oauth.LoginTransaction{
		State: "pending-state", CreatedAt: now, ExpiresAt: now + 120,
		Binding: oauth.LoginBinding{Browser: sha256.Sum256([]byte("browser fixture")), Callback: "https://portal.example.test/auth/callback"},
	}
	if err := writer.Create(t.Context(), "deployment", login); err != nil {
		t.Fatal(err)
	}
	if _, err := consumer.Claim(t.Context(), "other", login.State, login.Binding, "claim"); !errors.Is(err, oauth.ErrLoginInvalid) {
		t.Fatal("different provider namespace reached the pending login", err)
	}
	claimed, err := consumer.Claim(t.Context(), "deployment", login.State, login.Binding, "claim")
	if err != nil || claimed.Claim != "claim" {
		t.Fatal("a second runtime could not claim the pending login", err)
	}
	if _, err := writer.Claim(t.Context(), "deployment", login.State, login.Binding, "another"); !errors.Is(err, oauth.ErrLoginInvalid) {
		t.Fatal("the same transaction was claimed twice", err)
	}
	if err := writer.(io.Closer).Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.OAuthLoginStoreConfig(); !errors.Is(err, oauth.ErrLoginUnavailable) {
		t.Fatal("closed runtime still attested readiness", err)
	}
	if err := consumer.Complete(t.Context(), "deployment", login.State, "claim"); err != nil {
		t.Fatal("disposing one runtime closed a different runtime", err)
	}
	if _, err := consumer.Get(t.Context(), "deployment", login.State); !errors.Is(err, oauth.ErrLoginInvalid) {
		t.Fatal("completed transaction remained available", err)
	}
}
