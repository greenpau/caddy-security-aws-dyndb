package secrets_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	_ "github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	_ "github.com/greenpau/caddy-security"
	"github.com/greenpau/caddy-security/pkg/plugin"
	dbsecrets "github.com/greenpau/go-authcrunch-aws-dyndb/secrets"

	"github.com/greenpau/caddy-security-aws-dyndb/internal/testdynamo"
	adapter "github.com/greenpau/caddy-security-aws-dyndb/plugins/secrets"
)

func TestSecretsAdaptation(t *testing.T) {
	caddyAdapter := caddyconfig.GetAdapter("caddyfile")
	config := `{
	security {
		secrets dynamodb signer {
			table auth-config
			namespace staging
			region us-east-1
			record "portal signer"
			timeout 2s
		}
	}
}`
	adapted, warnings, err := caddyAdapter.Adapt(caddyfile.Format([]byte(config)), nil)
	if err != nil || len(warnings) != 0 {
		t.Fatal("adapt valid secrets declaration", err, warnings)
	}
	var result struct {
		Apps struct {
			Security struct {
				Secrets []struct {
					Driver string `json:"driver"`
					dbsecrets.Config
				} `json:"secrets_managers"`
			} `json:"security"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(adapted, &result); err != nil {
		t.Fatal(err)
	}
	values := result.Apps.Security.Secrets
	if len(values) != 1 || values[0].Driver != "dynamodb" || values[0].Config.Name != "signer" ||
		values[0].Record != "portal signer" || values[0].DynamoDB.Table != "auth-config" ||
		values[0].DynamoDB.Timeout != 2*time.Second {
		t.Fatal("unexpected native configuration", string(adapted))
	}
	for _, invalid := range []string{
		strings.Replace(config, "dynamodb signer", "dynamodb invalid:example", 1),
		strings.Replace(config, "record \"portal signer\"", "name other", 1),
		strings.Replace(config, "namespace staging", "value private-fixture", 1),
		strings.Replace(config, "record \"portal signer\"", "record \"portal signer\" extra", 1),
	} {
		if _, _, err := caddyAdapter.Adapt([]byte(invalid), nil); err == nil || strings.Contains(err.Error(), "private-fixture") {
			t.Fatal("invalid declaration accepted or value exposed", err)
		}
	}
}

func TestDynamoDBSecretSnapshots(t *testing.T) {
	cfg := dbsecrets.Config{DynamoDB: testdynamo.Config(t), Name: "signer", Record: "portal"}
	writer, err := dbsecrets.New(t.Context(), &cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = writer.Close() })
	payload := map[string]any{
		"secret.value": "synthetic-initial", "empty": "", "null": nil,
		"nested": map[string]any{"list": []any{json.Number("1234567890123456789012345")}},
	}
	if err := writer.Put(t.Context(), payload); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := caddy.NewContext(caddy.Context{Context: t.Context()})
	t.Cleanup(cancel)
	native, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	load := func() *adapter.Module {
		t.Helper()
		loaded, err := ctx.LoadModuleByID("security.secrets.dynamodb", native)
		if err != nil {
			t.Fatal(err)
		}
		return loaded.(*adapter.Module)
	}
	first := load()
	serialized, err := json.Marshal(first)
	if err != nil || strings.Contains(string(serialized), "synthetic-initial") {
		t.Fatal("runtime snapshot entered native configuration", err)
	}
	var manager plugin.SecretsManager = first
	metadata := manager.GetConfig(t.Context())
	if metadata["id"] != cfg.Name || metadata["record"] != cfg.Record || len(metadata) != 4 {
		t.Fatal("unexpected manager metadata")
	}
	metadata["id"] = "changed"
	if manager.GetConfig(t.Context())["id"] != cfg.Name {
		t.Fatal("metadata is shared")
	}
	snapshot, err := manager.GetSecret(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	snapshot["nested"].(map[string]any)["list"].([]any)[0] = "changed"
	check := func(snapshot plugin.SecretsManager, expected string) {
		t.Helper()
		value, err := snapshot.GetSecretByKey(t.Context(), "secret.value")
		if err != nil || value != expected {
			t.Fatal("unexpected exact-key secret", err)
		}
	}
	check(first, "synthetic-initial")
	nested, err := manager.GetSecretByKey(t.Context(), "nested")
	if err != nil || nested.(map[string]any)["list"].([]any)[0] != json.Number("1234567890123456789012345") {
		t.Fatal("secret snapshot was changed or lost numeric precision", err)
	}
	if _, err := manager.GetSecretByKey(t.Context(), "empty"); !errors.Is(err, dbsecrets.ErrInvalid) {
		t.Fatal("empty string returned", err)
	}
	if _, err := manager.GetSecretByKey(t.Context(), "absent"); !errors.Is(err, dbsecrets.ErrNotFound) {
		t.Fatal("missing key returned", err)
	}
	if result, err := manager.GetSecretByKey(t.Context(), "null"); err != nil || result != nil {
		t.Fatal("null was treated as missing", err)
	}
	payload["secret.value"] = "synthetic-rotated"
	if err := writer.Put(t.Context(), payload); err != nil {
		t.Fatal(err)
	}
	check(first, "synthetic-initial")
	check(load(), "synthetic-rotated")
	if err := writer.Delete(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := ctx.LoadModuleByID("security.secrets.dynamodb", native); err == nil || !strings.Contains(err.Error(), dbsecrets.ErrUnavailable.Error()) {
		t.Fatal("startup succeeded with missing record", err)
	}
	cancelled, stop := context.WithCancel(t.Context())
	stop()
	if _, err := first.GetSecret(cancelled); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled snapshot read succeeded", err)
	}
	if err := first.Cleanup(); err != nil {
		t.Fatal(err)
	}
	if _, err := first.GetSecret(t.Context()); !errors.Is(err, dbsecrets.ErrUnavailable) {
		t.Fatal("retired snapshot remains available", err)
	}
}
