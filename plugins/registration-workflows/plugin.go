// Package registrationworkflows registers the Caddy Security DynamoDB signup factory.
package registrationworkflows

import (
	"context"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/greenpau/caddy-security-aws-dyndb/internal/adapt"
	"github.com/greenpau/caddy-security/pkg/plugin"
	"github.com/greenpau/go-authcrunch-aws-dyndb/identitystore"
	"github.com/greenpau/go-authcrunch-aws-dyndb/registration"
	"github.com/greenpau/go-authcrunch-aws-dyndb/registration/parser"
	"github.com/greenpau/go-authcrunch/pkg/ids"
	"github.com/greenpau/go-authcrunch/pkg/messaging"
	"github.com/greenpau/go-authcrunch/pkg/registry"
)

// Module holds declarative signup configuration. Caddy Security owns its
// created workflows and the dependencies borrowed by those workflows.
type Module struct {
	registration.Config
}

func init() { caddy.RegisterModule(Module{}) }

// CaddyModule registers the DynamoDB registration-workflow driver.
func (Module) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "security.registration_workflows.dynamodb",
		New: func() caddy.Module { return new(Module) },
	}
}

// BackendConfig returns a detached normalized declaration without network I/O.
func (m *Module) BackendConfig() (*registration.Config, error) {
	if m == nil {
		return nil, registration.ErrInvalid
	}
	cfg := m.Config
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Validate checks a detached declaration without contacting runtime dependencies.
func (m *Module) Validate() error {
	_, err := m.BackendConfig()
	return err
}

// PortalBasePath identifies the configured mount for Caddy Security route validation.
func (m *Module) PortalBasePath() (string, error) {
	cfg, err := m.BackendConfig()
	if err != nil {
		return "", err
	}
	return cfg.BasePath, nil
}

// RegistrationWorkflowConfig derives the normalized AuthCrunch descriptor without opening storage.
func (m *Module) RegistrationWorkflowConfig() (*registry.ExternalUserRegistryConfig, error) {
	cfg, err := m.BackendConfig()
	if err != nil {
		return nil, err
	}
	return registry.NewExternalUserRegistryConfig(cfg.Name, "dynamodb", cfg.IdentityStore, cfg.Realm, cfg.EmailProvider, cfg)
}

// NewRegistrationWorkflow binds only the selected account store and outbox.
func (m *Module) NewRegistrationWorkflow(ctx context.Context, store ids.IdentityStore, provider messaging.Provider) (registry.Provider, error) {
	cfg, err := m.BackendConfig()
	if err != nil {
		return nil, err
	}
	accounts, ok := store.(*identitystore.Store)
	if !ok {
		return nil, registration.ErrInvalid
	}
	outbox, ok := provider.(registration.Outbox)
	if !ok {
		return nil, registration.ErrInvalid
	}
	workflow, err := registration.New(ctx, cfg, accounts, outbox)
	if err != nil {
		return nil, err
	}
	return workflow, nil
}

// UnmarshalCaddyfile parses the named signup block with the backend parser.
func (m *Module) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	cfg, err := adapt.Parse(d, parser.NewDynamoDBRegistrationConfigFromDirectives)
	if err != nil {
		return err
	}
	m.Config = *cfg
	return nil
}

var (
	_ caddy.Module                             = (*Module)(nil)
	_ caddy.Validator                          = (*Module)(nil)
	_ caddyfile.Unmarshaler                    = (*Module)(nil)
	_ plugin.RegistrationWorkflowBackendModule = (*Module)(nil)
	_ plugin.PortalMountMetadata               = (*Module)(nil)
)
