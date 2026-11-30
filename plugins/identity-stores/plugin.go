// Package identitystores registers the Caddy Security DynamoDB account factory.
package identitystores

import (
	"context"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/greenpau/caddy-security-aws-dyndb/internal/adapt"
	"github.com/greenpau/caddy-security/pkg/plugin"
	"github.com/greenpau/go-authcrunch-aws-dyndb/identitystore"
	"github.com/greenpau/go-authcrunch-aws-dyndb/identitystore/parser"
	"github.com/greenpau/go-authcrunch/pkg/ids"
)

// Module holds declarative account configuration. Caddy Security owns each
// store built from the declaration and closes it after draining the portal.
type Module struct {
	identitystore.Config
}

func init() { caddy.RegisterModule(Module{}) }

// CaddyModule registers the DynamoDB identity-store driver.
func (Module) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "security.identity_stores.dynamodb",
		New: func() caddy.Module { return new(Module) },
	}
}

// BackendConfig returns a detached normalized declaration without network I/O.
func (m *Module) BackendConfig() (*identitystore.Config, error) {
	if m == nil {
		return nil, identitystore.ErrInvalid
	}
	cfg := m.Config
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Validate checks a detached declaration without contacting DynamoDB.
func (m *Module) Validate() error {
	_, err := m.BackendConfig()
	return err
}

// IdentityStoreConfig derives the stable AuthCrunch descriptor without opening a store.
func (m *Module) IdentityStoreConfig() (*ids.ExternalIdentityStoreConfig, error) {
	cfg, err := m.BackendConfig()
	if err != nil {
		return nil, err
	}
	return ids.NewExternalIdentityStoreConfig(cfg.Name, "dynamodb", cfg.Realm, cfg)
}

// NewIdentityStore opens an app-owned DynamoDB handle for the selected account realm.
func (m *Module) NewIdentityStore(ctx context.Context) (ids.IdentityStore, error) {
	cfg, err := m.BackendConfig()
	if err != nil {
		return nil, err
	}
	store, err := identitystore.New(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return store, nil
}

// UnmarshalCaddyfile parses the named identity store's flat block with the backend parser.
func (m *Module) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	cfg, err := adapt.Parse(d, parser.NewDynamoDBIdentityStoreConfigFromDirectives)
	if err != nil {
		return err
	}
	m.Config = *cfg
	return nil
}

var (
	_ caddy.Module                      = (*Module)(nil)
	_ caddy.Validator                   = (*Module)(nil)
	_ caddyfile.Unmarshaler             = (*Module)(nil)
	_ plugin.IdentityStoreBackendModule = (*Module)(nil)
)
