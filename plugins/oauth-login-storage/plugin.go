// Package oauthloginstorage adapts pending DynamoDB OAuth transactions to Caddy.
package oauthloginstorage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"sync/atomic"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/greenpau/caddy-security-aws-dyndb/internal/adapt"
	"github.com/greenpau/caddy-security/pkg/plugin"
	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/oauthlogin"
	"github.com/greenpau/go-authcrunch-aws-dyndb/oauthlogin/parser"
	"github.com/greenpau/go-authcrunch/pkg/idp/oauth"
)

const driver = "dynamodb"

func init() { caddy.RegisterModule(DynamoDBOAuthLoginStore{}) }

// DynamoDBOAuthLoginStore declares a named Caddy Security OAuth login store.
type DynamoDBOAuthLoginStore struct {
	oauthlogin.Config
}

// CaddyModule registers the DynamoDB driver in Caddy Security's store namespace.
func (DynamoDBOAuthLoginStore) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID: "security.oauth_login_stores." + driver,
		New: func() caddy.Module {
			return new(DynamoDBOAuthLoginStore)
		},
	}
}

func (m *DynamoDBOAuthLoginStore) normalized() (oauthlogin.Config, error) {
	if m == nil {
		return oauthlogin.Config{}, dynamo.ErrConfig
	}
	cfg := m.Config
	err := cfg.Validate()
	return cfg, err
}

// Validate checks a detached copy without opening DynamoDB.
func (m *DynamoDBOAuthLoginStore) Validate() error {
	_, err := m.normalized()
	return err
}

// UnmarshalCaddyfile adapts literal settings through the backend parser.
func (m *DynamoDBOAuthLoginStore) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	cfg, err := adapt.Parse(d, parser.NewDynamoDBOAuthLoginStoreConfigFromDirectives)
	if err != nil {
		return err
	}
	m.Config = *cfg
	return nil
}

// PrepareOAuthLoginStore freezes normalized settings and metadata for Caddy.
func (m *DynamoDBOAuthLoginStore) PrepareOAuthLoginStore() (plugin.OAuthLoginStoreFactory, error) {
	cfg, err := m.normalized()
	if err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(cfg)
	if err != nil {
		return nil, dynamo.ErrConfig
	}
	digest := sha256.Sum256(encoded)
	descriptor := plugin.OAuthLoginStoreConfig{
		Name: cfg.Name, Driver: driver, ConfigHash: hex.EncodeToString(digest[:]),
	}
	if err := descriptor.Validate(); err != nil {
		return nil, dynamo.ErrConfig
	}
	return &factory{config: cfg, descriptor: descriptor}, nil
}

type factory struct {
	config     oauthlogin.Config
	descriptor plugin.OAuthLoginStoreConfig
}

func (f *factory) OAuthLoginStoreConfig() (plugin.OAuthLoginStoreConfig, error) {
	if f == nil {
		return plugin.OAuthLoginStoreConfig{}, oauth.ErrLoginUnavailable
	}
	return f.descriptor, nil
}

func (f *factory) NewOAuthLoginStore(ctx context.Context) (plugin.OAuthLoginStore, error) {
	if f == nil || ctx == nil {
		return nil, oauth.ErrLoginUnavailable
	}
	cfg := f.config
	store, err := oauthlogin.New(ctx, &cfg)
	if err != nil {
		return nil, err
	}
	return &runtimeStore{Store: store, descriptor: f.descriptor}, nil
}

type runtimeStore struct {
	*oauthlogin.Store
	descriptor plugin.OAuthLoginStoreConfig
	closed     atomic.Bool
}

func (s *runtimeStore) OAuthLoginStoreConfig() (plugin.OAuthLoginStoreConfig, error) {
	if s == nil || s.Store == nil || s.closed.Load() {
		return plugin.OAuthLoginStoreConfig{}, oauth.ErrLoginUnavailable
	}
	return s.descriptor, nil
}

func (s *runtimeStore) Close() error {
	if s == nil || s.Store == nil || s.closed.Swap(true) {
		return nil
	}
	return s.Store.Close()
}

var (
	_ caddy.Module                        = (*DynamoDBOAuthLoginStore)(nil)
	_ caddy.Validator                     = (*DynamoDBOAuthLoginStore)(nil)
	_ caddyfile.Unmarshaler               = (*DynamoDBOAuthLoginStore)(nil)
	_ plugin.OAuthLoginStoreBackendModule = (*DynamoDBOAuthLoginStore)(nil)
	_ plugin.OAuthLoginStoreFactory       = (*factory)(nil)
	_ plugin.OAuthLoginStore              = (*runtimeStore)(nil)
	_ io.Closer                           = (*runtimeStore)(nil)
)
