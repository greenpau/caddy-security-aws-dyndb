// Package messaging registers the DynamoDB outbox for Caddy Security.
package messaging

import (
	"context"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/greenpau/caddy-security/pkg/plugin"
	dbmail "github.com/greenpau/go-authcrunch-aws-dyndb/messaging"
	mailparser "github.com/greenpau/go-authcrunch-aws-dyndb/messaging/parser"
	authmail "github.com/greenpau/go-authcrunch/pkg/messaging"

	"github.com/greenpau/caddy-security-aws-dyndb/internal/adapt"
)

// Module declares a named queue. The security app owns the opened outbox.
type Module struct {
	dbmail.Config
}

func init() { caddy.RegisterModule(Module{}) }

// CaddyModule returns the outbox module registration.
func (Module) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID: "security.messaging.dynamodb", New: func() caddy.Module { return new(Module) },
	}
}

// BackendConfig returns a normalized detached configuration without network I/O.
func (m *Module) BackendConfig() (*dbmail.Config, error) {
	if m == nil {
		return nil, dbmail.ErrInvalid
	}
	config := m.Config
	if config.Validate() != nil {
		return nil, dbmail.ErrInvalid
	}
	return &config, nil
}

// Validate checks declarative options without opening an outbox.
func (m *Module) Validate() error {
	_, err := m.BackendConfig()
	return err
}

// MessagingProviderName identifies the instance selected by registration.
func (m *Module) MessagingProviderName() (string, error) {
	config, err := m.BackendConfig()
	if err != nil {
		return "", err
	}
	return config.Name, nil
}

// NewMessagingProvider transfers a fresh outbox to the security app.
func (m *Module) NewMessagingProvider(ctx context.Context) (authmail.Provider, error) {
	config, err := m.BackendConfig()
	if err != nil {
		return nil, err
	}
	outbox, err := dbmail.New(ctx, config)
	if err != nil {
		return nil, dbmail.ErrUnavailable
	}
	return outbox, nil
}

// UnmarshalCaddyfile parses messaging dynamodb provider <name> and its backend
// options. Run an independent consumer to deliver queued mail.
func (m *Module) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	config, err := adapt.Parse(d, mailparser.NewDynamoDBMessagingConfigFromDirectives)
	if err != nil {
		return err
	}
	m.Config = *config
	return nil
}

var (
	_ caddy.Module                          = (*Module)(nil)
	_ caddy.Validator                       = (*Module)(nil)
	_ caddyfile.Unmarshaler                 = (*Module)(nil)
	_ plugin.MessagingProviderBackendModule = (*Module)(nil)
)
