// Package refreshstorage adapts DynamoDB-managed refresh families to Caddy.
package refreshstorage

import (
	"context"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/greenpau/caddy-security-aws-dyndb/internal/adapt"
	"github.com/greenpau/caddy-security/pkg/plugin"
	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/refreshstore"
	"github.com/greenpau/go-authcrunch-aws-dyndb/refreshstore/parser"
	tokenrefresh "github.com/greenpau/go-authcrunch/pkg/authn/token_refresh"
)

func init() { caddy.RegisterModule(DynamoDBRefreshStore{}) }

// DynamoDBRefreshStore declares a named Caddy Security refresh backend.
type DynamoDBRefreshStore struct {
	refreshstore.Config
}

// CaddyModule registers DynamoDB with Caddy Security's refresh store loader.
func (DynamoDBRefreshStore) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID: "security.refresh_stores.dynamodb",
		New: func() caddy.Module {
			return new(DynamoDBRefreshStore)
		},
	}
}

func (m *DynamoDBRefreshStore) normalized() (refreshstore.Config, error) {
	if m == nil {
		return refreshstore.Config{}, dynamo.ErrConfig
	}
	cfg := m.Config
	err := cfg.Validate()
	return cfg, err
}

// Validate checks literal configuration without opening DynamoDB.
func (m *DynamoDBRefreshStore) Validate() error {
	_, err := m.normalized()
	return err
}

// UnmarshalCaddyfile hands the table scope and limits to the backend parser.
func (m *DynamoDBRefreshStore) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	cfg, err := adapt.Parse(d, parser.NewDynamoDBRefreshStorageConfigFromDirectives)
	if err != nil {
		return err
	}
	m.Config = *cfg
	return nil
}

// PrepareRefreshStore freezes the opening values and the core descriptor.
func (m *DynamoDBRefreshStore) PrepareRefreshStore() (plugin.RefreshStoreFactory, error) {
	cfg, err := m.normalized()
	if err != nil {
		return nil, err
	}
	descriptor, err := cfg.ExternalConfig()
	if err != nil {
		return nil, err
	}
	return &factory{config: cfg, descriptor: *descriptor}, nil
}

type factory struct {
	config     refreshstore.Config
	descriptor tokenrefresh.ExternalStoreConfig
}

func (f *factory) RefreshStoreConfig() (tokenrefresh.ExternalStoreConfig, error) {
	if f == nil {
		return tokenrefresh.ExternalStoreConfig{}, tokenrefresh.ErrUnavailable
	}
	return f.descriptor, nil
}

func (f *factory) NewRefreshStore(ctx context.Context) (tokenrefresh.ManagedStore, error) {
	if f == nil || ctx == nil {
		return nil, tokenrefresh.ErrUnavailable
	}
	cfg := f.config
	store, err := refreshstore.New(ctx, &cfg)
	if err != nil {
		return nil, err
	}
	return store, nil
}

var (
	_ caddy.Module                     = (*DynamoDBRefreshStore)(nil)
	_ caddy.Validator                  = (*DynamoDBRefreshStore)(nil)
	_ caddyfile.Unmarshaler            = (*DynamoDBRefreshStore)(nil)
	_ plugin.RefreshStoreBackendModule = (*DynamoDBRefreshStore)(nil)
	_ plugin.RefreshStoreFactory       = (*factory)(nil)
)
