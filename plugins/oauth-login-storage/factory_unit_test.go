package oauthloginstorage

import (
	"errors"
	"testing"

	"github.com/greenpau/go-authcrunch/pkg/idp/oauth"
)

func TestOAuthFactoryUnavailable(t *testing.T) {
	var invalid *DynamoDBOAuthLoginStore
	if err := invalid.Validate(); err == nil {
		t.Fatal("nil module validated")
	}
	if f, err := invalid.PrepareOAuthLoginStore(); err == nil || f != nil {
		t.Fatal("nil module prepared a factory")
	}
	var absent *factory
	if _, err := absent.OAuthLoginStoreConfig(); !errors.Is(err, oauth.ErrLoginUnavailable) {
		t.Fatal("nil factory attested configuration", err)
	}
	if store, err := absent.NewOAuthLoginStore(t.Context()); !errors.Is(err, oauth.ErrLoginUnavailable) || store != nil {
		t.Fatal("nil factory published a runtime", err)
	}
	if store, err := new(factory).NewOAuthLoginStore(nil); !errors.Is(err, oauth.ErrLoginUnavailable) || store != nil {
		t.Fatal("missing context published a runtime", err)
	}
}
