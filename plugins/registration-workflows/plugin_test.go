package registrationworkflows_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	_ "github.com/greenpau/caddy-security"
	_ "github.com/greenpau/caddy-security-aws-dyndb/plugins/identity-stores"
	registrationworkflows "github.com/greenpau/caddy-security-aws-dyndb/plugins/registration-workflows"
	"github.com/greenpau/caddy-security/pkg/plugin"
)

const body = `signup {
	table site-registration
	identity_store accounts
	realm staff
	email_provider mail
	public_origin https://auth.example.test
	base_path /tenant/auth
}`

func TestRegistrationDynamoDBModule(t *testing.T) {
	m := new(registrationworkflows.Module)
	if err := m.UnmarshalCaddyfile(caddyfile.NewTestDispenser(body)); err != nil {
		t.Fatal(err)
	}
	descriptor, err := m.RegistrationWorkflowConfig()
	if err != nil || descriptor.Name != "signup" || descriptor.IdentityStore != "accounts" ||
		descriptor.Realm != "staff" || descriptor.EmailProvider != "mail" || descriptor.Kind != "dynamodb" {
		t.Fatal("module descriptor lost its dependency bindings")
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := caddy.NewContext(caddy.Context{Context: t.Context()})
	defer cancel()
	entry, err := ctx.LoadModuleByID("security.registration_workflows.dynamodb", raw)
	if err != nil {
		t.Fatal("pure native admission", err)
	}
	decoded, ok := entry.(plugin.RegistrationWorkflowBackendModule)
	if !ok {
		t.Fatal("native module lost the typed registration factory")
	}
	reloaded, err := decoded.RegistrationWorkflowConfig()
	if err != nil || *descriptor != *reloaded {
		t.Fatal("descriptor changed across native JSON", err)
	}
	metadata, ok := entry.(plugin.PortalMountMetadata)
	if !ok {
		t.Fatal("native module lost its host mount contract")
	}
	path, err := metadata.PortalBasePath()
	if err != nil || path != "/tenant/auth" {
		t.Fatal("native module lost the enrollment mount", err)
	}
	after, err := json.Marshal(entry)
	if err != nil || !bytes.Equal(raw, after) {
		t.Fatal("native loading mutated a declaration", err)
	}
	if provider, err := decoded.NewRegistrationWorkflow(t.Context(), nil, nil); err == nil || provider != nil {
		t.Fatal("missing runtime dependencies did not fail cleanly")
	}
}

func TestRegistrationDynamoDBCaddyfileAdaptation(t *testing.T) {
	input := `{
	security {
		identity store dynamodb accounts {
			table site-identity
			realm staff
		}
		user registration dynamodb ` + body + `
		authentication portal portal {
			enable identity store accounts
			enable user registration signup
			crypto key sign-verify synthetic-caddy-registration-signing-key
		}
	}
}
https://auth.example.test {
	route /tenant/auth/* {
		authenticate with portal
	}
}`
	adapted, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(input), nil)
	if err != nil {
		t.Fatal("registration declaration adaptation", err)
	}
	var output struct {
		Apps struct {
			Security struct {
				RegistrationWorkflows []struct {
					registrationworkflows.Module
					Driver string `json:"driver"`
				} `json:"registration_workflows"`
			} `json:"security"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(adapted, &output); err != nil {
		t.Fatal(err)
	}
	modules := output.Apps.Security.RegistrationWorkflows
	if len(modules) != 1 || modules[0].Driver != "dynamodb" || modules[0].Name != "signup" ||
		modules[0].IdentityStore != "accounts" || modules[0].EmailProvider != "mail" || modules[0].BasePath != "/tenant/auth" {
		t.Fatal("adaptation lost named workflow dependencies")
	}
	for _, candidate := range []string{
		strings.Replace(input, "signup {", "signup surplus {", 1),
		strings.Replace(input, "email_provider mail", "email_provider mail\nemail_provider other", 1),
		strings.Replace(input, "https://auth.example.test", "http://auth.example.test", 1),
		strings.Replace(input, "base_path /tenant/auth", "base_path /tenant/connected-accounts", 1),
	} {
		if _, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(candidate), nil); err == nil {
			t.Fatal("registration Caddyfile accepted invalid structure")
		}
	}
}
