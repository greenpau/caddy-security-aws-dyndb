// Package secrets registers the DynamoDB secrets manager for Caddy Security.
package secrets

import (
	"context"
	"strings"
	"sync"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/greenpau/caddy-security/pkg/plugin"
	dbsecrets "github.com/greenpau/go-authcrunch-aws-dyndb/secrets"
	secretparser "github.com/greenpau/go-authcrunch-aws-dyndb/secrets/parser"

	"github.com/greenpau/caddy-security-aws-dyndb/internal/adapt"
)

// Module holds one immutable record snapshot for each Caddy configuration.
type Module struct {
	dbsecrets.Config

	mu     sync.RWMutex
	values map[string]any
	name   string
	record string
	closed bool
}

func init() { caddy.RegisterModule(new(Module)) }

// CaddyModule returns the secrets module registration.
func (*Module) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID: "security.secrets.dynamodb", New: func() caddy.Module { return new(Module) },
	}
}

// BackendConfig returns a normalized copy for Caddy's literal manager ID.
func (m *Module) BackendConfig() (*dbsecrets.Config, error) {
	if m == nil {
		return nil, dbsecrets.ErrInvalid
	}
	config := m.Config
	if strings.Contains(config.Name, ":") || config.Validate() != nil {
		return nil, dbsecrets.ErrInvalid
	}
	return &config, nil
}

// Validate checks the manager's declarative configuration without network I/O.
func (m *Module) Validate() error {
	_, err := m.BackendConfig()
	return err
}

// UnmarshalCaddyfile parses secrets dynamodb <id> followed by backend options.
func (m *Module) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	config, err := adapt.Parse(d, secretparser.NewDynamoDBSecretsConfigFromDirectives)
	if err != nil {
		return err
	}
	if strings.Contains(config.Name, ":") {
		return d.Errf("invalid DynamoDB secrets manager ID")
	}
	m.Config = *config
	return nil
}

// Provision fetches one coherent record before Caddy resolves its references.
// The snapshot is private and lasts until candidate retirement.
func (m *Module) Provision(ctx caddy.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.values != nil {
		return dbsecrets.ErrUnavailable
	}
	config, err := m.BackendConfig()
	if err != nil {
		return err
	}
	client, err := dbsecrets.New(ctx, config)
	if err != nil {
		return dbsecrets.ErrUnavailable
	}
	values, readErr := client.GetSecrets(ctx)
	closeErr := client.Close()
	if readErr != nil || closeErr != nil {
		return dbsecrets.ErrUnavailable
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	m.values = values
	m.name, m.record = config.Name, config.Record
	return nil
}

// GetConfig exposes detached identifiers used by Caddy to resolve lookups.
func (m *Module) GetConfig(context.Context) map[string]any {
	m.mu.RLock()
	defer m.mu.RUnlock()
	name, record := m.name, m.record
	if name == "" {
		name, record = m.Name, m.Record
	}
	return map[string]any{"id": name, "name": name, "kind": dbsecrets.Kind, "record": record}
}

// GetSecret returns an independent typed copy of the configured record.
func (m *Module) GetSecret(ctx context.Context) (map[string]any, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if m.values == nil {
		return nil, dbsecrets.ErrUnavailable
	}
	return cloneMap(m.values), nil
}

// GetSecretByKey selects exactly one field for this configuration snapshot.
func (m *Module) GetSecretByKey(ctx context.Context, key string) (any, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if m.values == nil {
		return nil, dbsecrets.ErrUnavailable
	}
	value, exists := m.values[key]
	if !exists {
		return nil, dbsecrets.ErrNotFound
	}
	if text, isString := value.(string); isString && text == "" {
		return nil, dbsecrets.ErrInvalid
	}
	return cloneValue(value), nil
}

// Cleanup discards the private record after current readers finish.
func (m *Module) Cleanup() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	m.values = nil
	return nil
}

func cloneMap(values map[string]any) map[string]any {
	cloned := make(map[string]any, len(values))
	for name, value := range values {
		cloned[name] = cloneValue(value)
	}
	return cloned
}

func cloneValue(value any) any {
	switch value := value.(type) {
	case map[string]any:
		return cloneMap(value)
	case []any:
		cloned := make([]any, len(value))
		for i, item := range value {
			cloned[i] = cloneValue(item)
		}
		return cloned
	default:
		return value
	}
}

var (
	_ caddy.Module          = (*Module)(nil)
	_ caddy.Provisioner     = (*Module)(nil)
	_ caddy.Validator       = (*Module)(nil)
	_ caddy.CleanerUpper    = (*Module)(nil)
	_ caddyfile.Unmarshaler = (*Module)(nil)
	_ plugin.SecretsManager = (*Module)(nil)
)
