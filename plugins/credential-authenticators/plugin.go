// Package credentials registers the Caddy Security DynamoDB API-key backend.
package credentials

import (
	"context"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/greenpau/caddy-security-aws-dyndb/internal/adapt"
	"github.com/greenpau/caddy-security/pkg/plugin"
	"github.com/greenpau/go-authcrunch-aws-dyndb/credentials"
	"github.com/greenpau/go-authcrunch-aws-dyndb/credentials/parser"
)

// Module declares a named fresh API-key authenticator.
type Module struct {
	credentials.Config
}

func init() { caddy.RegisterModule(Module{}) }

func (Module) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID: "security.credential_authenticators.dynamodb", New: func() caddy.Module { return new(Module) },
	}
}

func (m *Module) Validate() error {
	cfg := m.Config
	return cfg.Validate()
}

func (m *Module) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	cfg, err := adapt.Parse(d, parser.NewDynamoDBCredentialsConfigFromDirectives)
	if err != nil {
		return err
	}
	m.Config = *cfg
	return nil
}

func (m *Module) CredentialIdentity() (name, realm string) {
	return m.Config.Name, m.Config.Realm
}

func (m *Module) NewCredentialAuthenticator(ctx context.Context) (plugin.CredentialAuthenticator, error) {
	runtime, err := credentials.New(ctx, &m.Config)
	if err != nil {
		return nil, err
	}
	return runtime, nil
}

var (
	_ caddy.Module                                = (*Module)(nil)
	_ caddy.Validator                             = (*Module)(nil)
	_ caddyfile.Unmarshaler                       = (*Module)(nil)
	_ plugin.CredentialAuthenticatorBackendModule = (*Module)(nil)
)
