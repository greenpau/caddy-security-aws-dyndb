package documentsstorage_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	security "github.com/greenpau/caddy-security"
	companion "github.com/greenpau/caddy-security-aws-dyndb/plugins/documents-storage"
	"github.com/greenpau/go-authcrunch-aws-dyndb/documentsstore"
	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch/pkg/authn/documents"
)

func TestDocumentsStoreAdaptAndPrepare(t *testing.T) {
	const source = `{
	security {
		documents store "staff vault" {
			driver dynamodb
			table authcrunch
			namespace staff
			s3_bucket private-vault
			s3_timeout 15s
		}
	}
}`
	adapter := caddyconfig.GetAdapter("caddyfile")
	raw, _, err := adapter.Adapt([]byte(source), nil)
	if err != nil {
		t.Fatal(err)
	}
	var configuration caddy.Config
	if err := json.Unmarshal(raw, &configuration); err != nil {
		t.Fatal(err)
	}
	app := new(security.App)
	if err := json.Unmarshal(configuration.AppsRaw["security"], app); err != nil {
		t.Fatal(err)
	}
	ctx, stop := caddy.NewContext(caddy.Context{Context: t.Context()})
	t.Cleanup(stop)
	loaded, err := ctx.LoadModule(app, "DocumentsStoreConfigs")
	if err != nil {
		t.Fatal(err)
	}
	modules := loaded.([]any)
	if len(modules) != 1 {
		t.Fatalf("configured stores = %d", len(modules))
	}
	m, ok := modules[0].(*companion.DynamoDBDocumentsStore)
	if !ok || m.Name != "staff vault" || m.DynamoDB.Namespace != "staff" || m.S3.Bucket != "private-vault" || m.S3.Timeout != 15*time.Second {
		t.Fatalf("incorrect Caddy module configuration: %+v", modules[0])
	}
	f, err := m.PrepareDocumentsStore()
	if err != nil || f.DocumentsStoreName() != m.Name {
		t.Fatal("could not prepare the store", err)
	}
	m.Name = "changed"
	if f.DocumentsStoreName() != "staff vault" {
		t.Fatal("changing the module changed the factory name")
	}
	if store, err := f.NewDocumentsStore(t.Context(), documents.Config{Store: "changed"}, "portal"); store != nil || !errors.Is(err, documents.ErrConfig) {
		t.Fatal("factory accepted a different store name", err)
	}
	for _, replacement := range []string{"s3_bucket Invalid/Vault", "s3_bucket private-vault\n\t\t\ts3_bucket other", "unknown val", "s3_bucket {\n\t\t\t unknown try\n\t\t\t}"} {
		candidate := strings.Replace(source, "s3_bucket private-vault", replacement, 1)
		if _, _, err := adapter.Adapt([]byte(candidate), nil); err == nil {
			t.Errorf("accepted invalid store directive %q", replacement)
		}
	}
}

func TestDocumentsStoreLiteralValidation(t *testing.T) {
	var m *companion.DynamoDBDocumentsStore
	if f, err := m.PrepareDocumentsStore(); f != nil || !errors.Is(err, documents.ErrConfig) {
		t.Fatal("nil module created a factory", err)
	}
	m = &companion.DynamoDBDocumentsStore{Config: documentsstore.Config{
		Name: "vault", DynamoDB: dynamo.Config{Table: "authcrunch"}, S3: documentsstore.S3Config{Bucket: "private-vault"},
	}}
	if err := m.Validate(); err != nil || m.DynamoDB.Timeout != 0 || m.S3.Timeout != 0 {
		t.Fatal("literal validation failed or changed the module", err)
	}
	m.S3.Bucket = ""
	if f, err := m.PrepareDocumentsStore(); f != nil || !errors.Is(err, documentsstore.ErrS3Config) {
		t.Fatal("invalid S3 configuration created a factory", err)
	}
}
