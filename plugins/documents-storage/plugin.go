// Package documentsstorage registers the DynamoDB and S3 File Vault module.
package documentsstorage

import (
	"context"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/greenpau/caddy-security-aws-dyndb/internal/adapt"
	"github.com/greenpau/caddy-security/pkg/plugin"
	"github.com/greenpau/go-authcrunch-aws-dyndb/documentsstore"
	"github.com/greenpau/go-authcrunch-aws-dyndb/documentsstore/parser"
	"github.com/greenpau/go-authcrunch/pkg/authn/documents"
)

func init() { caddy.RegisterModule(DynamoDBDocumentsStore{}) }

// DynamoDBDocumentsStore declares a named Caddy Security File Vault backend.
type DynamoDBDocumentsStore struct {
	documentsstore.Config
}

// CaddyModule registers the DynamoDB and S3 driver with Caddy Security.
func (DynamoDBDocumentsStore) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID: "security.documents_stores.dynamodb",
		New: func() caddy.Module {
			return new(DynamoDBDocumentsStore)
		},
	}
}

// Validate checks configuration without contacting AWS.
func (m *DynamoDBDocumentsStore) Validate() error {
	_, err := m.PrepareDocumentsStore()
	return err
}

// UnmarshalCaddyfile delegates directive parsing to the Go backend.
func (m *DynamoDBDocumentsStore) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	c, err := adapt.Parse(d, parser.NewDynamoDBDocumentsStoreConfigFromDirectives)
	if err != nil {
		return err
	}
	m.Config = *c
	return nil
}

// PrepareDocumentsStore captures configuration for a portal-owned store.
func (m *DynamoDBDocumentsStore) PrepareDocumentsStore() (plugin.DocumentsStoreFactory, error) {
	if m == nil {
		return nil, documents.ErrConfig
	}
	open, err := m.Config.Factory()
	if err != nil {
		return nil, err
	}
	return factory{name: m.Name, open: open}, nil
}

type factory struct {
	name string
	open documents.Factory
}

func (f factory) DocumentsStoreName() string { return f.name }

func (f factory) NewDocumentsStore(ctx context.Context, settings documents.Config, portalName string) (documents.Backend, error) {
	return f.open(ctx, settings, portalName)
}

var (
	_ caddy.Module                       = (*DynamoDBDocumentsStore)(nil)
	_ caddy.Validator                    = (*DynamoDBDocumentsStore)(nil)
	_ caddyfile.Unmarshaler              = (*DynamoDBDocumentsStore)(nil)
	_ plugin.DocumentsStoreBackendModule = (*DynamoDBDocumentsStore)(nil)
	_ plugin.DocumentsStoreFactory       = factory{}
)
