// Package ticket registers the Caddy Security DynamoDB ticket provider.
package ticket

import (
	"context"
	"errors"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/greenpau/caddy-security-aws-dyndb/internal/adapt"
	"github.com/greenpau/caddy-security/pkg/plugin"
	"github.com/greenpau/go-authcrunch-aws-dyndb/ticket"
	"github.com/greenpau/go-authcrunch-aws-dyndb/ticket/parser"
	"github.com/greenpau/go-authcrunch/pkg/idp"
)

// Module declares browser-bound ticket federation.
type Module struct {
	ticket.Config
}

func init() { caddy.RegisterModule(Module{}) }

func (Module) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID: "security.identity_providers.dynamodb", New: func() caddy.Module { return new(Module) },
	}
}

func validated(cfg ticket.Config) (ticket.Config, error) {
	if cfg.Attachment != nil {
		return ticket.Config{}, errors.New("Caddy Security does not support local attachment for this ticket module")
	}
	if err := cfg.Validate(); err != nil {
		return ticket.Config{}, err
	}
	return cfg, nil
}

func (m *Module) Validate() error {
	_, err := validated(m.Config)
	return err
}

func (m *Module) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	cfg, err := adapt.Parse(d, parser.NewDynamoDBTicketProviderConfigFromDirectives)
	if err != nil {
		return err
	}
	if _, err := validated(*cfg); err != nil {
		return err
	}
	m.Config = *cfg
	return nil
}

func (m *Module) IdentityProviderConfig() (*idp.ExternalIdentityProviderConfig, error) {
	cfg, err := validated(m.Config)
	if err != nil {
		return nil, err
	}
	return cfg.ExternalConfig()
}

func (m *Module) PortalBasePath() (string, error) {
	cfg, err := validated(m.Config)
	return cfg.BasePath, err
}

func (m *Module) NewIdentityProvider(ctx context.Context) (idp.IdentityProvider, error) {
	cfg, err := validated(m.Config)
	if err != nil {
		return nil, err
	}
	provider, err := ticket.New(ctx, &cfg)
	if err != nil {
		return nil, err
	}
	return provider, nil
}

var (
	_ caddy.Module                         = (*Module)(nil)
	_ caddy.Validator                      = (*Module)(nil)
	_ caddyfile.Unmarshaler                = (*Module)(nil)
	_ plugin.IdentityProviderBackendModule = (*Module)(nil)
	_ plugin.PortalMountMetadata           = (*Module)(nil)
)
