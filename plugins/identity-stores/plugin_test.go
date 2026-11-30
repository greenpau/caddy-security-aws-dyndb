package identitystores_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	_ "github.com/greenpau/caddy-security"
	identitystores "github.com/greenpau/caddy-security-aws-dyndb/plugins/identity-stores"
	"github.com/greenpau/caddy-security/pkg/plugin"
)

const body = `accounts {
	table site-identity
	realm staff
	namespace "Example organization"
	timeout 750ms
}`

func TestIdentityStoreDynamoDBModule(t *testing.T) {
	m := new(identitystores.Module)
	if err := m.UnmarshalCaddyfile(caddyfile.NewTestDispenser(body)); err != nil {
		t.Fatal(err)
	}
	descriptor, err := m.IdentityStoreConfig()
	if err != nil || descriptor.Name != "accounts" || descriptor.Realm != "staff" ||
		descriptor.Kind != "dynamodb" || descriptor.ConfigDigest == "" {
		t.Fatal("module descriptor lost its identity")
	}
	if m.DynamoDB.Timeout != 750*time.Millisecond || m.DynamoDB.Namespace != "Example organization" {
		t.Fatal("module parser lost quoted setting or timeout")
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := caddy.NewContext(caddy.Context{Context: t.Context()})
	defer cancel()
	entry, err := ctx.LoadModuleByID("security.identity_stores.dynamodb", raw)
	if err != nil {
		t.Fatal("pure native admission", err)
	}
	decoded, ok := entry.(plugin.IdentityStoreBackendModule)
	if !ok {
		t.Fatal("native module lost its typed factory")
	}
	reloaded, err := decoded.IdentityStoreConfig()
	if err != nil || *descriptor != *reloaded {
		t.Fatal("descriptor changed across native JSON", err)
	}
	after, err := json.Marshal(entry)
	if err != nil || !bytes.Equal(raw, after) {
		t.Fatal("native loading mutated a declaration", err)
	}
	unexpected := bytes.Replace(raw, []byte(`"table"`), []byte(`"unexpected":"invalid","table"`), 1)
	if _, err := ctx.LoadModuleByID("security.identity_stores.dynamodb", unexpected); err == nil {
		t.Fatal("native backend accepted an unknown field")
	}
}

func TestIdentityStoreDynamoDBCaddyfileAdaptation(t *testing.T) {
	input := `{
	security {
		identity store dynamodb ` + body + `
		authentication portal portal {
			enable identity store accounts
			crypto key sign-verify synthetic-caddy-identity-signing-key
		}
	}
}
https://auth.example.test {
	route /auth/* {
		authenticate with portal
	}
}`
	adapted, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(input), nil)
	if err != nil {
		t.Fatal("identity declaration adaptation", err)
	}
	var output struct {
		Apps struct {
			Security struct {
				IdentityStores []struct {
					identitystores.Module
					Driver string `json:"driver"`
				} `json:"identity_stores"`
			} `json:"security"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(adapted, &output); err != nil {
		t.Fatal(err)
	}
	modules := output.Apps.Security.IdentityStores
	if len(modules) != 1 || modules[0].Driver != "dynamodb" || modules[0].Name != "accounts" ||
		modules[0].Realm != "staff" || modules[0].DynamoDB.Table != "site-identity" {
		t.Fatal("adaptation lost named DynamoDB identity binding")
	}
	for _, rejection := range []string{
		strings.Replace(input, "accounts {", "accounts surplus {", 1),
		strings.Replace(input, "realm staff", "realm staff\nrealm replacement", 1),
		strings.Replace(input, "realm staff", "realm staff {\n key nested\n }", 1),
		strings.Replace(input, "realm staff", "realm \"\"", 1),
	} {
		if _, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(rejection), nil); err == nil {
			t.Fatal("identity Caddyfile accepted invalid structure")
		}
	}
}
