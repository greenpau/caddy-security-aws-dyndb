package refreshstorage

import (
	"errors"
	"testing"

	tokenrefresh "github.com/greenpau/go-authcrunch/pkg/authn/token_refresh"
)

func TestRefreshFactoryUnavailable(t *testing.T) {
	var invalid *DynamoDBRefreshStore
	if err := invalid.Validate(); err == nil {
		t.Fatal("nil module validated")
	}
	if f, err := invalid.PrepareRefreshStore(); err == nil || f != nil {
		t.Fatal("nil module prepared a factory")
	}
	var absent *factory
	if _, err := absent.RefreshStoreConfig(); !errors.Is(err, tokenrefresh.ErrUnavailable) {
		t.Fatal("nil factory attested configuration", err)
	}
	if store, err := absent.NewRefreshStore(t.Context()); !errors.Is(err, tokenrefresh.ErrUnavailable) || store != nil {
		t.Fatal("nil factory published a runtime", err)
	}
	if store, err := new(factory).NewRefreshStore(nil); !errors.Is(err, tokenrefresh.ErrUnavailable) || store != nil {
		t.Fatal("missing context published a runtime", err)
	}
}
