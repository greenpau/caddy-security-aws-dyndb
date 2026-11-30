package ticket_test

import (
	"fmt"
	"testing"

	"github.com/caddyserver/caddy/v2/caddyconfig"
	_ "github.com/greenpau/caddy-security"
	_ "github.com/greenpau/caddy-security-aws-dyndb/plugins/ticket-provider"
)

func TestTicketCaddyfileRequiresCanonicalBrowserAuthorities(t *testing.T) {
	const source = `{
    security {
        identity provider dynamodb trusted {
            table tickets
            realm app
            public_origin %s
            issuer_url %s
        }
    }
}`
	adapter := caddyconfig.GetAdapter("caddyfile")
	for _, example := range []struct {
		name, portal, issuer string
		wantValid            bool
	}{
		{"canonical", "https://127.0.0.1:8443", "https://issuer.test/login", true},
		{"default HTTPS port", "https://portal.test:443", "https://issuer.test/login", false},
		{"rewritten portal port", "https://127.0.0.1:08443", "https://issuer.test/login", false},
		{"short IPv4 issuer", "https://portal.test", "https://127.1/login", false},
		{"rewritten IPv6 issuer", "https://portal.test", "https://[0:0:0:0:0:0:0:1]/login", false},
	} {
		t.Run(example.name, func(t *testing.T) {
			_, _, err := adapter.Adapt([]byte(fmt.Sprintf(source, example.portal, example.issuer)), nil)
			if (err == nil) != example.wantValid {
				t.Fatalf("unexpected ticket adaptation result: %v", err)
			}
		})
	}
}
