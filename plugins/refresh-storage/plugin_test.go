package refreshstorage_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	security "github.com/greenpau/caddy-security"
	"github.com/greenpau/caddy-security-aws-dyndb/internal/testdynamo"
	companion "github.com/greenpau/caddy-security-aws-dyndb/plugins/refresh-storage"
	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/refreshstore"
	tokenrefresh "github.com/greenpau/go-authcrunch/pkg/authn/token_refresh"
)

const refreshCaddyfile = `{
	security {
		token refresh store dynamodb "staff refresh" {
			table %s
			namespace deployment
			region us-east-1
			endpoint %s
			max_sessions 7
			max_rotations 9
		}
	}
}`

func loadRefreshModule(t *testing.T, table, endpoint string) *companion.DynamoDBRefreshStore {
	t.Helper()
	raw, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(fmt.Sprintf(refreshCaddyfile, table, endpoint)), nil)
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
	result, err := ctx.LoadModule(&app, "RefreshStoreConfigs")
	if err != nil {
		t.Fatal(err)
	}
	modules := result.([]any)
	if len(modules) != 1 {
		t.Fatalf("expected one refresh module, got %d", len(modules))
	}
	module, ok := modules[0].(*companion.DynamoDBRefreshStore)
	if !ok {
		t.Fatal("configured driver did not select the DynamoDB refresh module")
	}
	return module
}

func TestRefreshStoreAdaptAndPreflight(t *testing.T) {
	module := loadRefreshModule(t, "refresh", "http://127.0.0.1:1")
	if module.Name != "staff refresh" || module.DynamoDB.Namespace != "deployment" || module.MaxSessions != 7 || module.MaxRotations != 9 {
		t.Fatalf("incorrectly adapted Caddyfile: %#v", module.Config)
	}
	factory, err := module.PrepareRefreshStore()
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := factory.RefreshStoreConfig()
	if err != nil || metadata.Validate() != nil || metadata.Name != module.Name || metadata.Kind != refreshstore.Kind {
		t.Fatal("invalid detached factory metadata", err)
	}
	module.DynamoDB.Table = "changed"
	module.MaxRotations = 2
	expected := metadata
	metadata.ConfigDigest = "changed"
	frozen, err := factory.RefreshStoreConfig()
	if err != nil || frozen != expected {
		t.Fatal("factory metadata changed after module or caller mutation", err)
	}
	replacement, err := module.PrepareRefreshStore()
	if err != nil {
		t.Fatal(err)
	}
	changed, err := replacement.RefreshStoreConfig()
	if err != nil || changed.ConfigDigest == frozen.ConfigDigest {
		t.Fatal("changed settings retained the old digest", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if runtime, err := factory.NewRefreshStore(ctx); runtime != nil || err == nil {
		t.Fatal("failed construction returned a runtime", err)
	}

	invalid := []string{
		`table refresh
		 table again`,
		`table refresh
		 max_sessions 0`,
		`table refresh
		 max_rotations 100001`,
		`table refresh
		 nested {
		  max_sessions 2
		 }`,
	}
	for _, directives := range invalid {
		caddyfile := "{\n security {\n token refresh store dynamodb refresh {\n" + directives + "\n }\n }\n}"
		if _, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(caddyfile), nil); err == nil {
			t.Fatalf("accepted invalid backend directives %q", directives)
		}
	}

	defaults := &companion.DynamoDBRefreshStore{Config: refreshstore.Config{Name: "refresh", DynamoDB: dynamo.Config{Table: "refresh"}}}
	if err := defaults.Validate(); err != nil {
		t.Fatal(err)
	}
	normal, err := defaults.PrepareRefreshStore()
	if err != nil {
		t.Fatal(err)
	}
	if defaults.MaxSessions != 0 || defaults.MaxRotations != 0 || defaults.DynamoDB.Timeout != 0 {
		t.Fatal("preflight mutated the declared config")
	}
	descriptor, err := normal.RefreshStoreConfig()
	if err != nil || descriptor.MaxSessions != 10000 || descriptor.MaxRotations != 1024 {
		t.Fatal("factory did not attest the effective defaults", err)
	}
}

func TestDynamoLocalRefreshStoreFactory(t *testing.T) {
	db := testdynamo.Config(t)
	module := loadRefreshModule(t, db.Table, db.Endpoint)
	factory, err := module.PrepareRefreshStore()
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := factory.RefreshStoreConfig()
	if err != nil {
		t.Fatal(err)
	}
	module.DynamoDB.Table = "wrong-table"
	module.MaxRotations = 2
	open := func() tokenrefresh.ManagedStore {
		t.Helper()
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		store, err := factory.NewRefreshStore(ctx)
		if err != nil {
			t.Fatal("prepared constructor opened the wrong table or scope:", err)
		}
		t.Cleanup(func() { _ = store.(io.Closer).Close() })
		binding := tokenrefresh.ExternalStoreBinding{Config: &metadata, Store: store}
		if _, err := binding.Prepare(t.Context()); err != nil {
			t.Fatal("runtime did not attest its prepared config", err)
		}
		return store
	}
	writer, consumer := open(), open()
	generation := tokenrefresh.Generation{Namespace: strings.Repeat("1", 64), ID: strings.Repeat("2", 64)}
	active := func(store tokenrefresh.ManagedStore) tokenrefresh.ActiveStore {
		t.Helper()
		view, err := store.ActivateGeneration(t.Context(), generation)
		if err != nil {
			t.Fatal(err)
		}
		return view
	}
	now := time.Now().Unix()
	binding := tokenrefresh.Binding{Portal: "staff", Origin: "https://login.example.test", BasePath: "/auth",
		Transport: tokenrefresh.CookieTransport, Namespace: generation.Namespace, Generation: generation.ID}
	family := tokenrefresh.Session{
		ID: "family", Current: sha256.Sum256([]byte("initial token digest fixture")),
		Principal: tokenrefresh.Principal{Backend: "accounts", Realm: "staff", UserID: "user-id", Subject: "user",
			AuthTime: now, Methods: []string{"password"}},
		Binding: binding, IdleExpiresAt: now + 180, AbsoluteExpiresAt: now + 240,
	}
	first, second := active(writer), active(consumer)
	if err := first.Create(t.Context(), family, now+100); err != nil {
		t.Fatal(err)
	}
	if err := writer.(io.Closer).Close(); err != nil {
		t.Fatal(err)
	}
	if err := first.ValidateSession(t.Context(), family.ID, binding); !errors.Is(err, tokenrefresh.ErrUnavailable) {
		t.Fatal("closed store retained an active view", err)
	}
	snapshot, err := second.Lookup(t.Context(), family.Current, binding)
	if err != nil || snapshot.ID != family.ID {
		t.Fatal("closing one runtime revoked its peer's state", err)
	}
	next := sha256.Sum256([]byte("next token digest fixture"))
	if err := second.Rotate(t.Context(), snapshot, next, now+200, now+100); err != nil {
		t.Fatal(err)
	}
	generation.ID = strings.Repeat("3", 64)
	if _, err := consumer.ActivateGeneration(t.Context(), generation); err != nil {
		t.Fatal(err)
	}
	if _, err := second.Lookup(t.Context(), next, binding); !errors.Is(err, tokenrefresh.ErrInvalid) {
		t.Fatal("retired generation retained refresh authority", err)
	}
}
