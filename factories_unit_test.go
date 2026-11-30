package dynamodb

import (
	"context"
	"errors"
	"io"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/greenpau/caddy-security-aws-dyndb/internal/testdynamo"
	keyplugin "github.com/greenpau/caddy-security-aws-dyndb/plugins/credential-authenticators"
	identityplugin "github.com/greenpau/caddy-security-aws-dyndb/plugins/identity-stores"
	mailplugin "github.com/greenpau/caddy-security-aws-dyndb/plugins/messaging"
	loginplugin "github.com/greenpau/caddy-security-aws-dyndb/plugins/oauth-login-storage"
	refreshplugin "github.com/greenpau/caddy-security-aws-dyndb/plugins/refresh-storage"
	registrationplugin "github.com/greenpau/caddy-security-aws-dyndb/plugins/registration-workflows"
	secretsplugin "github.com/greenpau/caddy-security-aws-dyndb/plugins/secrets"
	ticketplugin "github.com/greenpau/caddy-security-aws-dyndb/plugins/ticket-provider"
	"github.com/greenpau/go-authcrunch-aws-dyndb/credentials"
	"github.com/greenpau/go-authcrunch-aws-dyndb/identitystore"
	dbmail "github.com/greenpau/go-authcrunch-aws-dyndb/messaging"
	"github.com/greenpau/go-authcrunch-aws-dyndb/oauthlogin"
	"github.com/greenpau/go-authcrunch-aws-dyndb/refreshstore"
	"github.com/greenpau/go-authcrunch-aws-dyndb/registration"
	"github.com/greenpau/go-authcrunch-aws-dyndb/secrets"
	"github.com/greenpau/go-authcrunch-aws-dyndb/ticket"
	"github.com/greenpau/go-authcrunch/pkg/identity/attachment"
	"github.com/greenpau/go-authcrunch/pkg/messaging"
)

func TestDynamoDBFactoriesHandoff(t *testing.T) {
	db := testdynamo.Mock(t, nil)
	keys := &keyplugin.Module{Config: credentials.Config{DynamoDB: db, Name: "tokens", Realm: "api"}}
	if err := keys.Validate(); err != nil {
		t.Fatal(err)
	}
	if name, realm := keys.CredentialIdentity(); name != "tokens" || realm != "api" {
		t.Fatal("wrong credential identity")
	}
	auth, err := keys.NewCredentialAuthenticator(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer auth.Close()
	if auth.GetName() != "tokens" || !auth.RequireFreshAuthentication() {
		t.Fatal("Caddy authenticator lost its identity or freshness contract")
	}

	tickets := &ticketplugin.Module{Config: ticket.Config{
		DynamoDB: db, Name: "application", Realm: "trusted", BasePath: "/tenant/auth",
		PublicOrigin: "https://auth.example.test", IssuerURL: "https://issuer.example.test/login",
	}}
	if err := tickets.Validate(); err != nil {
		t.Fatal(err)
	}
	if path, err := tickets.PortalBasePath(); err != nil || path != "/tenant/auth" {
		t.Fatal("ticket mount changed", err)
	}
	descriptor, err := tickets.IdentityProviderConfig()
	if err != nil || descriptor.Name != "application" || descriptor.Realm != "trusted" || descriptor.Driver != "ticket" {
		t.Fatal("ticket descriptor lost its identity", err)
	}
	provider, err := tickets.NewIdentityProvider(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer provider.(io.Closer).Close()
	actualTicket, ok := provider.(*ticket.Provider)
	if !ok || actualTicket.CallbackURL() != "https://auth.example.test/tenant/auth/provider/trusted" {
		t.Fatal("ticket factory lost the concrete provider or callback")
	}

	stores := &identityplugin.Module{Config: identitystore.Config{DynamoDB: db, Name: "accounts", Realm: "staff"}}
	identity, err := stores.NewIdentityStore(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer identity.(io.Closer).Close()
	if _, ok := identity.(*identitystore.Store); !ok || identity.GetName() != "accounts" || identity.GetRealm() != "staff" {
		t.Fatal("identity factory lost the Go backend or realm")
	}
	outboxes := &mailplugin.Module{Config: dbmail.Config{DynamoDB: db, Name: "mail"}}
	if err := outboxes.Validate(); err != nil {
		t.Fatal(err)
	}
	if name, err := outboxes.MessagingProviderName(); err != nil || name != "mail" {
		t.Fatal("outbox factory has wrong name", err)
	}
	outbox, err := outboxes.NewMessagingProvider(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer outbox.(io.Closer).Close()
	if _, ok := outbox.(*dbmail.Outbox); !ok || outbox.AsMap()["name"] != "mail" {
		t.Fatal("outbox factory lost its queue interface")
	}
	registries := &registrationplugin.Module{Config: registration.Config{
		DynamoDB: db, Name: "signup", Realm: "staff", IdentityStore: "accounts", EmailProvider: "mail",
		PublicOrigin: "https://auth.example.test",
	}}
	workflow, err := registries.NewRegistrationWorkflow(t.Context(), identity, outbox)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := workflow.(*registration.Workflow); !ok || workflow.GetName() != "signup" || workflow.GetIdentityStoreName() != "accounts" {
		t.Fatal("registry factory lost its workflow identity")
	}
	if err := workflow.(io.Closer).Close(); err != nil {
		t.Fatal(err)
	}
	if outbox.Validate() != nil || !identity.Configured() {
		t.Fatal("registry incorrectly closed borrowed dependencies")
	}

	logins := &loginplugin.DynamoDBOAuthLoginStore{Config: oauthlogin.Config{DynamoDB: db, Name: "shared"}}
	loginFactory, err := logins.PrepareOAuthLoginStore()
	if err != nil {
		t.Fatal(err)
	}
	login, err := loginFactory.NewOAuthLoginStore(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	wantLogin, err := loginFactory.OAuthLoginStoreConfig()
	gotLogin, actualErr := login.OAuthLoginStoreConfig()
	if err != nil || actualErr != nil || wantLogin != gotLogin || gotLogin.Name != "shared" {
		t.Fatal("OAuth constructor failed to preserve frozen metadata", err, actualErr)
	}
	if err := login.(io.Closer).Close(); err != nil {
		t.Fatal(err)
	}
	if err := login.(io.Closer).Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := login.OAuthLoginStoreConfig(); err == nil {
		t.Fatal("retired OAuth runtime still attested metadata")
	}

	refresh := &refreshplugin.DynamoDBRefreshStore{Config: refreshstore.Config{DynamoDB: db, Name: "browser"}}
	refreshFactory, err := refresh.PrepareRefreshStore()
	if err != nil {
		t.Fatal(err)
	}
	runtime, err := refreshFactory.NewRefreshStore(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.(io.Closer).Close()
	metadata, err := runtime.Metadata()
	prepared, prepareErr := refreshFactory.RefreshStoreConfig()
	if err != nil || prepareErr != nil || metadata.ConfigDigest != prepared.ConfigDigest {
		t.Fatal("refresh generation factory lost its descriptor", err, prepareErr)
	}
}

type wrongDelivery struct{}

func (wrongDelivery) Validate() error                  { return nil }
func (wrongDelivery) AsMap() map[string]any            { return map[string]any{"name": "mail"} }
func (wrongDelivery) Kind() string                     { return "stub" }
func (wrongDelivery) Send(*messaging.SendInput) error  { return nil }
func (wrongDelivery) CheckReady(context.Context) error { return errBackend }

func TestFactoriesRejectInvalidOrUnavailableDependencies(t *testing.T) {
	db := testdynamo.Mock(t, nil)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	keys := &keyplugin.Module{Config: credentials.Config{DynamoDB: db, Name: "tokens", Realm: "api"}}
	if runtime, err := keys.NewCredentialAuthenticator(ctx); err == nil || runtime != nil {
		t.Fatal("cancelled credentials constructor published a runtime")
	}
	if err := keys.UnmarshalCaddyfile(caddyfile.NewTestDispenser("tokens {\n table accounts\n realm\n}")); err == nil {
		t.Fatal("accepted invalid credentials declaration")
	}

	var nilIdentity *identityplugin.Module
	if descriptor, err := nilIdentity.IdentityStoreConfig(); err == nil || descriptor != nil {
		t.Fatal("nil identity declaration yielded a descriptor")
	}
	if backend, err := nilIdentity.NewIdentityStore(ctx); err == nil || backend != nil {
		t.Fatal("nil identity declaration yielded a backend")
	}
	if err := new(identityplugin.Module).Validate(); err == nil {
		t.Fatal("identity store with incomplete declaration validated")
	}
	stores := &identityplugin.Module{Config: identitystore.Config{DynamoDB: db, Name: "accounts", Realm: "staff"}}
	if backend, err := stores.NewIdentityStore(ctx); err == nil || backend != nil {
		t.Fatal("cancelled identity constructor published a runtime")
	}

	var nilMessaging *mailplugin.Module
	if cfg, err := nilMessaging.BackendConfig(); err == nil || cfg != nil {
		t.Fatal("nil messaging declaration yielded a backend config")
	}
	if name, err := new(mailplugin.Module).MessagingProviderName(); err == nil || name != "" {
		t.Fatal("invalid messaging declaration yielded a name")
	}
	if backend, err := new(mailplugin.Module).NewMessagingProvider(ctx); err == nil || backend != nil {
		t.Fatal("invalid messaging declaration yielded a backend")
	}
	outboxes := &mailplugin.Module{Config: dbmail.Config{DynamoDB: db, Name: "mail"}}
	if backend, err := outboxes.NewMessagingProvider(ctx); !errors.Is(err, dbmail.ErrUnavailable) || backend != nil {
		t.Fatal("cancelled messaging constructor published a runtime", err)
	}

	var nilRegistration *registrationplugin.Module
	if path, err := nilRegistration.PortalBasePath(); err == nil || path != "" {
		t.Fatal("nil registration declaration yielded a mount")
	}
	if descriptor, err := nilRegistration.RegistrationWorkflowConfig(); err == nil || descriptor != nil {
		t.Fatal("nil registration declaration yielded a descriptor")
	}
	if backend, err := nilRegistration.NewRegistrationWorkflow(ctx, nil, nil); err == nil || backend != nil {
		t.Fatal("nil registration declaration yielded a backend")
	}
	if err := new(registrationplugin.Module).Validate(); err == nil {
		t.Fatal("registration workflow with incomplete declaration validated")
	}
	workflow := &registrationplugin.Module{Config: registration.Config{
		DynamoDB: db, Name: "signup", Realm: "staff", IdentityStore: "accounts", EmailProvider: "mail",
		PublicOrigin: "https://auth.example.test",
	}}
	accounts, err := stores.NewIdentityStore(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer accounts.(io.Closer).Close()
	wrongMail := &mailplugin.Module{Config: dbmail.Config{DynamoDB: db, Name: "other-mail"}}
	mismatched, err := wrongMail.NewMessagingProvider(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer mismatched.(io.Closer).Close()
	var nilOutbox *dbmail.Outbox
	for _, provider := range []messaging.Provider{nil, new(messaging.FileProvider), wrongDelivery{}, nilOutbox, mismatched, &wrongDelivery{}} {
		if backend, err := workflow.NewRegistrationWorkflow(t.Context(), accounts, provider); err == nil || backend != nil {
			t.Fatal("registration accepted an invalid or unavailable outbox")
		}
	}

	if err := new(ticketplugin.Module).Validate(); err == nil {
		t.Fatal("ticket provider with incomplete declaration validated")
	}
	if err := new(ticketplugin.Module).UnmarshalCaddyfile(caddyfile.NewTestDispenser("ticket")); err == nil {
		t.Fatal("ticket provider with missing body adapted")
	}
	invalidTicket := &ticketplugin.Module{Config: ticket.Config{Attachment: new(attachment.Config)}}
	if err := invalidTicket.Validate(); err == nil {
		t.Fatal("explicit ticket attachment accepted by host")
	}
	if descriptor, err := invalidTicket.IdentityProviderConfig(); err == nil || descriptor != nil {
		t.Fatal("ticket attachment yielded a descriptor")
	}
	if provider, err := invalidTicket.NewIdentityProvider(ctx); err == nil || provider != nil {
		t.Fatal("ticket attachment published a runtime")
	}
	tickets := &ticketplugin.Module{Config: ticket.Config{
		DynamoDB: db, Name: "application", Realm: "trusted",
		PublicOrigin: "https://auth.example.test", IssuerURL: "https://issuer.example.test/login",
	}}
	if provider, err := tickets.NewIdentityProvider(ctx); err == nil || provider != nil {
		t.Fatal("cancelled ticket factory published a runtime")
	}
}

func TestSecretsModuleStartupUnit(t *testing.T) {
	db := testdynamo.Mock(t, map[string]any{"portal": map[string]any{
		"empty": "", "null": nil, "nested": map[string]any{"list": []any{"first"}},
	}})
	ctx, stop := caddy.NewContext(caddy.Context{Context: t.Context()})
	defer stop()
	var nilModule *secretsplugin.Module
	if cfg, err := nilModule.BackendConfig(); err == nil || cfg != nil {
		t.Fatal("nil secrets declaration yielded configuration")
	}
	invalid := &secretsplugin.Module{Config: secrets.Config{DynamoDB: db, Name: "invalid:name", Record: "portal"}}
	if err := invalid.Validate(); err == nil {
		t.Fatal("colon accepted in manager ID")
	}
	if err := invalid.Provision(ctx); err == nil {
		t.Fatal("invalid module provisioned")
	}
	missing := &secretsplugin.Module{Config: secrets.Config{DynamoDB: db, Name: "manager", Record: "missing"}}
	if err := missing.Provision(ctx); !errors.Is(err, secrets.ErrUnavailable) {
		t.Fatal("missing record did not fail startup", err)
	}
	module := &secretsplugin.Module{Config: secrets.Config{DynamoDB: db, Name: "manager", Record: "portal"}}
	before := module.GetConfig(t.Context())
	if before["id"] != "manager" || before["record"] != "portal" {
		t.Fatal("declarative metadata unavailable before provisioning")
	}
	if _, err := module.GetSecretByKey(t.Context(), "nested"); !errors.Is(err, secrets.ErrUnavailable) {
		t.Fatal("unprovisioned key resolved", err)
	}
	if err := module.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := module.Provision(ctx); err != nil {
		t.Fatal(err)
	}
	if err := module.Provision(ctx); !errors.Is(err, secrets.ErrUnavailable) {
		t.Fatal("active candidate accepted reprovision", err)
	}
	module.Config.Name = "changed"
	if module.GetConfig(t.Context())["id"] != "manager" {
		t.Fatal("runtime metadata followed mutable declaration")
	}
	snapshot, err := module.GetSecret(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	snapshot["nested"].(map[string]any)["list"].([]any)[0] = "changed"
	nested, err := module.GetSecretByKey(t.Context(), "nested")
	if err != nil || nested.(map[string]any)["list"].([]any)[0] != "first" {
		t.Fatal("snapshot values escaped by reference", err)
	}
	if _, err := module.GetSecretByKey(t.Context(), "empty"); !errors.Is(err, secrets.ErrInvalid) {
		t.Fatal("empty value returned", err)
	}
	if _, err := module.GetSecretByKey(t.Context(), "missing"); !errors.Is(err, secrets.ErrNotFound) {
		t.Fatal("missing key returned", err)
	}
	if v, err := module.GetSecretByKey(t.Context(), "null"); err != nil || v != nil {
		t.Fatal("null changed to missing", err)
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := module.GetSecret(cancelled); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled whole snapshot lookup did not stop", err)
	}
	if _, err := module.GetSecretByKey(cancelled, "null"); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled key lookup did not stop", err)
	}
	if err := module.Cleanup(); err != nil {
		t.Fatal(err)
	}
	if _, err := module.GetSecret(t.Context()); !errors.Is(err, secrets.ErrUnavailable) {
		t.Fatal("cleanup did not clear snapshot", err)
	}
	cancelledCaddy, stopCancelled := caddy.NewContext(caddy.Context{Context: cancelled})
	defer stopCancelled()
	if err := (&secretsplugin.Module{Config: secrets.Config{DynamoDB: db, Name: "second", Record: "portal"}}).Provision(cancelledCaddy); !errors.Is(err, secrets.ErrUnavailable) {
		t.Fatal("cancelled startup did not fail closed", err)
	}
}
