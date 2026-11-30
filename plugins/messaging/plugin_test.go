package messaging_test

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
	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	dbmail "github.com/greenpau/go-authcrunch-aws-dyndb/messaging"
	authmail "github.com/greenpau/go-authcrunch/pkg/messaging"

	"github.com/greenpau/caddy-security-aws-dyndb/internal/testdynamo"
	adapter "github.com/greenpau/caddy-security-aws-dyndb/plugins/messaging"
)

func TestMessagingAdaptation(t *testing.T) {
	caddyAdapter := caddyconfig.GetAdapter("caddyfile")
	config := `{
	security {
		messaging dynamodb provider notifications {
			table auth-config
			namespace staging
			region us-east-1
			timeout 2s
		}
	}
}`
	adapted, warnings, err := caddyAdapter.Adapt(caddyfile.Format([]byte(config)), nil)
	if err != nil || len(warnings) != 0 {
		t.Fatal("adapt valid messaging declaration", err, warnings)
	}
	var result struct {
		Apps struct {
			Security struct {
				Messaging []struct {
					Driver string `json:"driver"`
					dbmail.Config
				} `json:"messaging_providers"`
			} `json:"security"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(adapted, &result); err != nil {
		t.Fatal(err)
	}
	values := result.Apps.Security.Messaging
	if len(values) != 1 || values[0].Driver != "dynamodb" || values[0].Name != "notifications" ||
		values[0].DynamoDB.Table != "auth-config" || values[0].DynamoDB.Timeout != 2*time.Second {
		t.Fatal("unexpected native configuration", string(adapted))
	}
	for _, invalid := range []string{
		strings.Replace(config, "timeout 2s", "delivery local-smtp", 1),
		strings.Replace(config, "timeout 2s", "table other-table", 1),
		strings.Replace(config, "timeout 2s", "name other-queue", 1),
		strings.Replace(config, "timeout 2s", "credentials private-fixture", 1),
	} {
		if _, _, err := caddyAdapter.Adapt([]byte(invalid), nil); err == nil || strings.Contains(err.Error(), "private-fixture") {
			t.Fatal("invalid declaration accepted or value exposed", err)
		}
	}
}

func TestMessagingFactoryRejectsNullQueueMetadata(t *testing.T) {
	db := testdynamo.Mock(t, map[string]any{"queue_state": json.RawMessage("null")})
	factory := &adapter.Module{Config: dbmail.Config{DynamoDB: db, Name: "mail"}}
	provider, err := factory.NewMessagingProvider(t.Context())
	if provider != nil || !errors.Is(err, dbmail.ErrUnavailable) {
		t.Fatal("published a messaging provider with null queue metadata", err)
	}
}

func TestDynamoDBMessagingFactory(t *testing.T) {
	cfg := dbmail.Config{DynamoDB: testdynamo.Config(t), Name: "notifications"}
	native, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := caddy.NewContext(caddy.Context{Context: t.Context()})
	t.Cleanup(cancel)
	loaded, err := ctx.LoadModuleByID("security.messaging.dynamodb", native)
	if err != nil {
		t.Fatal(err)
	}
	var factory plugin.MessagingProviderBackendModule = loaded.(*adapter.Module)
	if name, err := factory.MessagingProviderName(); err != nil || name != cfg.Name {
		t.Fatal("invalid factory name", err)
	}
	newOutbox := func() *dbmail.Outbox {
		t.Helper()
		setup, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		provider, err := factory.NewMessagingProvider(setup)
		if err != nil {
			t.Fatal(err)
		}
		queue := provider.(*dbmail.Outbox)
		t.Cleanup(func() { _ = queue.Close() })
		return queue
	}
	producer := newOutbox()
	delivery := newOutbox()
	if producer == delivery {
		t.Fatal("factory shared close ownership")
	}
	if err := producer.SendContext(t.Context(), &authmail.SendInput{
		Subject: "Confirm registration", Body: "content", Recipients: []string{"someone@example.test"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := producer.Close(); err != nil {
		t.Fatal(err)
	}
	cancel()

	// This record is normally updated atomically with queue operations.
	// Simulate invalid persisted metadata through the real storage API.
	db, err := dynamo.Open(t.Context(), cfg.DynamoDB)
	if err != nil {
		t.Fatal(err)
	}
	storedQueue, err := db.Scope("messaging", "outbox")
	if err != nil {
		t.Fatal(err)
	}
	key := dynamo.Key{Partition: "metadata", ID: "queue_state"}
	var counters json.RawMessage
	version, err := storedQueue.Get(t.Context(), key, &counters)
	if err != nil {
		t.Fatal(err)
	}
	if err := storedQueue.Commit(t.Context(), dynamo.Mutation{Key: key, Version: version, Delete: true}); err != nil {
		t.Fatal(err)
	}
	if provider, err := factory.NewMessagingProvider(t.Context()); provider != nil || !errors.Is(err, dbmail.ErrUnavailable) {
		t.Fatal("published a provider with missing metadata and retained work", err)
	}
	if message, err := delivery.Claim(t.Context()); message != nil || !errors.Is(err, dbmail.ErrUnavailable) {
		t.Fatal("active consumer treated corrupt metadata as an empty queue", err)
	}
	if err := storedQueue.Commit(t.Context(), dynamo.Mutation{Key: key, Value: counters}); err != nil {
		t.Fatal(err)
	}
	message, err := delivery.Claim(t.Context())
	if err != nil || message.Subject != "Confirm registration" {
		t.Fatal("reopened outbox did not deliver accepted work", err)
	}
	if err := delivery.Acknowledge(t.Context(), message.ID, message.Lease); err != nil {
		t.Fatal(err)
	}
	if _, err := delivery.Claim(t.Context()); !errors.Is(err, dbmail.ErrEmpty) {
		t.Fatal("work remained after acknowledgement", err)
	}
}
