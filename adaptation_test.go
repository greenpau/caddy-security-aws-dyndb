package dynamodb_test

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	_ "github.com/caddyserver/caddy/v2/modules/standard"
	_ "github.com/greenpau/caddy-security"
	_ "github.com/greenpau/caddy-security-aws-dyndb"
)

func TestCaddyfileAdaptsEveryBackend(t *testing.T) {
	moduleIDs := []string{
		"security.credential_authenticators.dynamodb", "security.identity_stores.dynamodb",
		"security.identity_providers.dynamodb", "security.messaging.dynamodb",
		"security.oauth_login_stores.dynamodb", "security.refresh_stores.dynamodb",
		"security.registration_workflows.dynamodb", "security.secrets.dynamodb",
	}
	names := caddy.Modules()
	for _, want := range moduleIDs {
		if !slices.Contains(names, want) {
			t.Fatalf("missing module %s", want)
		}
	}
	config := `{
 security {
  secrets dynamodb signing {
   table auth-data
   record signing
  }
  credential authenticator dynamodb keys {
   table auth-data
   realm api
  }
  identity store dynamodb accounts {
   table auth-data
   realm staff
  }
  identity provider dynamodb application {
   table auth-data
   realm application
   public_origin https://portal.example.test
   issuer_url https://app.example.test/login
  }
  oauth login store dynamodb pending {
   table auth-data
   capacity 200
  }
  messaging dynamodb provider mail {
   table auth-data
  }
  user registration dynamodb signup {
   table auth-data
   identity_store accounts
   email_provider mail
   realm staff
   public_origin https://portal.example.test
  }
  token refresh store dynamodb refresh {
   table auth-data
   max_sessions 500
  }
  authentication portal portal {
   enable identity store accounts
   enable identity provider application
   enable user registration signup
   crypto key sign-verify secrets:signing:key
  }
  authorization policy api {
   crypto key verify secrets:signing:key
   with api key auth portal keys realm api
   allow roles authp/user
   disable auth redirect
  }
 }
}
https://portal.example.test {
 route /auth* {
  authenticate with portal
 }
 route /protected {
  authorize with api
  respond "authorized"
 }
}
`
	adapter := caddyconfig.GetAdapter("caddyfile")
	data, _, err := adapter.Adapt([]byte(config), nil)
	if err != nil {
		t.Fatal(err)
	}
	var tree any
	if err := json.Unmarshal(data, &tree); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"signing", "keys", "accounts", "application", "pending", "mail", "signup", "refresh"} {
		if !strings.Contains(string(data), fmt.Sprintf(`"name":%q`, key)) {
			t.Errorf("adapted JSON missing backend %s", key)
		}
	}
	if strings.Count(string(data), `"driver":"dynamodb"`) != len(moduleIDs) ||
		strings.Count(string(data), `"table":"auth-data"`) != len(moduleIDs) {
		t.Fatal("adapter lost a backend or table declaration")
	}
	for _, replacement := range []string{
		"table auth-data\n   table other-data",
		"table auth-data\n   name duplicate",
		"table auth-data\n   table_name secret-diagnostic",
		"table auth-data\n   nested {\n     argument value\n   }",
		"table auth-data extra",
	} {
		bad := strings.Replace(config, "table auth-data", replacement, 1)
		if _, _, err := adapter.Adapt([]byte(bad), nil); err == nil || strings.Contains(err.Error(), "secret-diagnostic") {
			t.Errorf("adapter accepted malformed or exposed diagnostics: %v", err)
		}
	}
	bad := strings.Replace(config, "realm application", "realm application\n   attach to local identity store localdb", 1)
	if _, _, err := adapter.Adapt([]byte(bad), nil); err == nil {
		t.Fatal("configured an attachment the host cannot bind")
	}
}
