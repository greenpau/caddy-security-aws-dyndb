package dynamodb

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/greenpau/caddy-security-aws-dyndb/internal/testdynamo"
	dbcredentials "github.com/greenpau/go-authcrunch-aws-dyndb/credentials"
	"github.com/greenpau/go-authcrunch-aws-dyndb/identitystore"
	dbmail "github.com/greenpau/go-authcrunch-aws-dyndb/messaging"
	"github.com/greenpau/go-authcrunch-aws-dyndb/secrets"
	"github.com/greenpau/go-authcrunch/pkg/credentials"
	"github.com/greenpau/go-authcrunch/pkg/messaging"
	"github.com/spf13/cobra"
)

var errBackend = errors.New("backend failure")

type fakeSecret struct {
	payload map[string]any
	deleted bool
	closed  bool
}

func (s *fakeSecret) Put(_ context.Context, payload map[string]any) error {
	s.payload = payload
	return nil
}
func (s *fakeSecret) Delete(context.Context) error { s.deleted = true; return nil }
func (s *fakeSecret) Close() error                 { s.closed = true; return nil }

type fakeKey struct {
	issueErr  error
	revokeErr error
	revoked   string
	subject   string
	email     string
	roles     []string
	expires   time.Time
	closed    bool
}

func (s *fakeKey) Issue(_ context.Context, subject, email string, roles []string, expires time.Time) (string, error) {
	s.subject, s.email, s.roles, s.expires = subject, email, roles, expires
	return "test-api-key", s.issueErr
}
func (s *fakeKey) Revoke(_ context.Context, key string) error {
	s.revoked = key
	return s.revokeErr
}
func (s *fakeKey) Close() error { s.closed = true; return nil }

type failedWriter struct{}

func (failedWriter) Write([]byte) (int, error) { return 0, errBackend }

type fakeIdentity struct {
	action   string
	account  identitystore.Account
	password string
	closed   bool
}

func (s *fakeIdentity) Create(_ context.Context, account *identitystore.Account, password string) (map[string]any, error) {
	s.action, s.account, s.password = "create", *account, password
	return nil, nil
}
func (s *fakeIdentity) SetPassword(_ context.Context, username, email, password string) error {
	s.password = password
	return s.set("set-password", username, email)
}
func (s *fakeIdentity) OverwriteUserRoles(username, email string, roles []string) (map[string]any, error) {
	s.account.Roles = roles
	return nil, s.set("roles", username, email)
}
func (s *fakeIdentity) EnableUser(username, email string) error {
	return s.set("enable", username, email)
}
func (s *fakeIdentity) DisableUser(username, email string) error {
	return s.set("disable", username, email)
}
func (s *fakeIdentity) DeleteUser(username, email string) error {
	return s.set("delete", username, email)
}
func (s *fakeIdentity) RecoverAbandonedLock(_ context.Context, username, email string) error {
	return s.set("recover-lock", username, email)
}
func (s *fakeIdentity) set(action, username, email string) error {
	s.action, s.account.Username, s.account.Email = action, username, email
	return nil
}
func (s *fakeIdentity) Close() error { s.closed = true; return nil }

func runCommand(ctx context.Context, backends *commandBackends, in io.Reader, out io.Writer, args ...string) error {
	cmd := &cobra.Command{Use: "security-dynamodb", SilenceErrors: true}
	if backends == nil {
		setupCommand(cmd)
	} else {
		setupCommandWith(cmd, *backends)
	}
	cmd.SetArgs(args)
	cmd.SetIn(in)
	cmd.SetOut(out)
	cmd.SetErr(out)
	return cmd.ExecuteContext(ctx)
}

func TestCommandHelpAndInputErrors(t *testing.T) {
	for _, args := range [][]string{nil, {"secret"}, {"api-key"}, {"identity"}} {
		out := new(bytes.Buffer)
		if err := runCommand(t.Context(), nil, strings.NewReader(""), out, args...); err != nil || !strings.Contains(out.String(), "Usage:") {
			t.Fatal("command did not show help", err)
		}
	}
	for _, args := range [][]string{
		{"secret", "put"}, {"secret", "delete"}, {"api-key", "issue"}, {"api-key", "revoke"},
		{"identity", "create", "--roles", "staff"}, {"identity", "enable"},
		{"identity", "recover-lock", "--fenced"}, {"smtp-worker"},
	} {
		input := "synthetic-input"
		if args[0] == "secret" {
			input = `{"fixture":"value"}`
		}
		if err := runCommand(t.Context(), nil, strings.NewReader(input), io.Discard, args...); err == nil {
			t.Errorf("missing backend configuration accepted for %v", args)
		}
	}
	for _, args := range [][]string{{"secret", "put"}, {"api-key", "revoke"}, {"identity", "set-password"}} {
		if err := runCommand(t.Context(), nil, strings.NewReader(""), io.Discard, args...); err == nil {
			t.Errorf("missing standard input accepted for %v", args)
		}
	}
}

func TestSecretCommandsPassTypedPrivateInput(t *testing.T) {
	instance := new(fakeSecret)
	backends := &commandBackends{secrets: func(_ context.Context, cfg *secrets.Config) (secretClient, error) {
		if cfg.DynamoDB.Table != "table" || cfg.Name != "startup" || cfg.Record != "signer" {
			t.Fatal("incorrect secret binding")
		}
		return instance, nil
	}}
	for _, action := range []string{"put", "delete"} {
		instance.closed = false
		out := new(bytes.Buffer)
		err := runCommand(t.Context(), backends, strings.NewReader(`{"nested":{"x":9007199254740993}}`), out,
			"secret", action, "--table", "table", "--name", "startup", "--record", "signer")
		if err != nil || !instance.closed || out.Len() != 0 {
			t.Fatal("secret command failed to close silently", err)
		}
	}
	if !instance.deleted || instance.payload["nested"].(map[string]any)["x"] != json.Number("9007199254740993") {
		t.Fatal("typed secret payload or deletion was lost")
	}
}

func TestAPIKeyCommandsHandleOutputFailure(t *testing.T) {
	issue := []string{"api-key", "issue", "--table", "keys", "--name", "test", "--realm", "staff",
		"--subject", "uid", "--email", "alice@example.test", "--roles", "staff,reader", "--lifetime", "12m"}
	for _, test := range []struct {
		name   string
		client fakeKey
		writer io.Writer
		want   string
	}{
		{"issued", fakeKey{}, new(bytes.Buffer), ""},
		{"issuance failure", fakeKey{issueErr: errBackend}, new(bytes.Buffer), "backend failure"},
		{"output failure", fakeKey{}, failedWriter{}, "key output failed and the key was revoked"},
		{"uncertain revocation", fakeKey{revokeErr: errBackend}, failedWriter{}, "key output failed and revocation is uncertain"},
	} {
		t.Run(test.name, func(t *testing.T) {
			backends := &commandBackends{keys: func(_ context.Context, cfg *dbcredentials.Config) (keyClient, error) {
				if cfg.DynamoDB.Table != "keys" || cfg.Name != "test" || cfg.Realm != "staff" {
					t.Fatal("incorrect key realm binding")
				}
				return &test.client, nil
			}}
			err := runCommand(t.Context(), backends, strings.NewReader(""), test.writer, issue...)
			if (err == nil) != (test.want == "") || (err != nil && err.Error() != test.want) || !test.client.closed {
				t.Fatal("unexpected key issuance result", err)
			}
			if test.client.subject != "uid" || test.client.email != "alice@example.test" ||
				!reflect.DeepEqual(test.client.roles, []string{"staff", "reader"}) || time.Until(test.client.expires) < 11*time.Minute {
				t.Fatal("key metadata or lifetime was lost")
			}
			if _, failed := test.writer.(failedWriter); failed && test.client.revoked != "test-api-key" {
				t.Fatal("failed output left key untracked")
			}
			if out, ok := test.writer.(*bytes.Buffer); ok {
				if test.want == "" && out.String() != "test-api-key\n" || test.want != "" && out.Len() != 0 {
					t.Fatal("unexpected issuance output")
				}
			}
		})
	}
	client := new(fakeKey)
	backends := &commandBackends{keys: func(context.Context, *dbcredentials.Config) (keyClient, error) { return client, nil }}
	if err := runCommand(t.Context(), backends, strings.NewReader("test-api-key\r\n"), io.Discard, "api-key", "revoke"); err != nil ||
		client.revoked != "test-api-key" || !client.closed {
		t.Fatal("revoke failed to consume private input", err)
	}
}

func TestIdentityCommandsBindExactAccount(t *testing.T) {
	for _, action := range []string{"create", "set-password", "roles", "enable", "disable", "delete", "recover-lock"} {
		t.Run(action, func(t *testing.T) {
			client := new(fakeIdentity)
			backends := &commandBackends{identity: func(_ context.Context, cfg *identitystore.Config) (identityClient, error) {
				if cfg.DynamoDB.Table != "accounts" || cfg.Name != "users" || cfg.Realm != "staff" {
					t.Fatal("incorrect identity store binding")
				}
				return client, nil
			}}
			args := []string{"identity", action, "--username", "alice", "--email", "alice@example.test",
				"--table", "accounts", "--name", "users", "--realm", "staff"}
			if action == "create" || action == "roles" {
				args = append(args, "--roles", "staff,reader")
			}
			if action == "create" {
				args = append(args, "--full-name", "Alice Example")
			}
			if action == "recover-lock" {
				args = append(args, "--fenced")
			}
			if err := runCommand(t.Context(), backends, strings.NewReader("fixture-password"), io.Discard, args...); err != nil {
				t.Fatal(err)
			}
			if !client.closed || client.action != action || client.account.Username != "alice" || client.account.Email != "alice@example.test" {
				t.Fatal("wrong account action or ownership")
			}
			if (action == "create" || action == "set-password") && client.password != "fixture-password" {
				t.Fatal("password was lost")
			}
			if (action == "create" || action == "roles") && !reflect.DeepEqual(client.account.Roles, []string{"staff", "reader"}) {
				t.Fatal("roles were lost")
			}
			if action == "create" && client.account.Name != "Alice Example" {
				t.Fatal("display name was lost")
			}
		})
	}
}

type closeFunc func() error

func (f closeFunc) Close() error { return f() }

func TestSMTPWorkerCommandAndCleanup(t *testing.T) {
	t.Setenv("DYNAMODB_SMTP_USERNAME", "smtp-user")
	t.Setenv("DYNAMODB_SMTP_PASSWORD", "smtp-pass")
	for _, passwordless := range []bool{true, false} {
		backends := &commandBackends{worker: func(_ context.Context, cfg *dbmail.Config, transport *messaging.EmailProvider, credential *credentials.GenericCredential) error {
			if cfg.DynamoDB.Table != "outbox" || cfg.Name != "mail" || transport.Passwordless != passwordless ||
				transport.Protocol != "smtps" || transport.Address != "mail.example.test:465" || transport.SenderEmail != "mail@example.test" {
				t.Fatal("worker lost its transport configuration")
			}
			if passwordless && credential != nil || !passwordless &&
				(credential == nil || credential.Username != "smtp-user" || credential.Password != "smtp-pass" || credential.Name != transport.Credentials) {
				t.Fatal("worker received incorrect credential binding")
			}
			return errBackend
		}}
		args := []string{"smtp-worker", "--table", "outbox", "--name", "mail", "--address", "mail.example.test:465", "--sender", "mail@example.test"}
		if passwordless {
			args = append(args, "--passwordless")
		}
		if err := runCommand(t.Context(), backends, strings.NewReader(""), io.Discard, args...); !errors.Is(err, errBackend) {
			t.Fatal("worker failure was lost", err)
		}
	}

	config := &dbmail.Config{DynamoDB: testdynamo.Mock(t, nil), Name: "mail"}
	if err := runSMTPWorker(t.Context(), config, &messaging.EmailProvider{}, nil); !errors.Is(err, dbmail.ErrInvalid) {
		t.Fatal("worker accepted invalid SMTP configuration", err)
	}
	for _, failStartup := range []bool{true, false} {
		var opened *dbmail.Outbox
		shutdown := false
		ctx, cancel := context.WithCancel(t.Context())
		err := runSMTPWorkerWith(ctx, config, nil, nil, func(ctx context.Context, cfg *dbmail.Config) (*dbmail.Outbox, error) {
			queue, err := dbmail.New(ctx, cfg)
			opened = queue
			return queue, err
		}, func(_ context.Context, queue *dbmail.Outbox, _ *messaging.EmailProvider, _ *credentials.GenericCredential) (io.Closer, error) {
			if failStartup {
				return nil, errBackend
			}
			cancel()
			return closeFunc(func() error {
				if err := queue.Validate(); err != nil {
					t.Fatal("queue was disposed before worker", err)
				}
				shutdown = true
				return errBackend
			}), nil
		})
		cancel()
		if !errors.Is(err, errBackend) || shutdown == failStartup || opened == nil || opened.Validate() == nil {
			t.Fatal("worker failure or resource lifetime was lost", err)
		}
	}
}

func TestSecretCommandRejectsAmbiguousJSONBeforeOpeningStorage(t *testing.T) {
	t.Parallel()
	backends := &commandBackends{secrets: func(context.Context, *secrets.Config) (secretClient, error) {
		t.Error("malformed input reached storage")
		return nil, errBackend
	}}
	for _, input := range []string{
		"{\"key\":\"private-fixture\",\"key\":\"replacement\"}",
		"{\"key\":\"private-fixture\\ud800\"}",
		"{\"nested\":{\"key\":\"private-fixture\",\"\\u006bey\":null}}",
	} {
		out := new(bytes.Buffer)
		err := runCommand(t.Context(), backends, strings.NewReader(input), out, "secret", "put")
		if !errors.Is(err, secrets.ErrInvalid) || strings.Contains(out.String(), "private-fixture") {
			t.Fatal("secret command accepted or echoed ambiguous input", err)
		}
	}
}

func TestCancelledWorkerSetupNeverStartsDelivery(t *testing.T) {
	config := &dbmail.Config{DynamoDB: testdynamo.Mock(t, nil), Name: "mail"}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var opened *dbmail.Outbox
	err := runSMTPWorkerWith(ctx, config, nil, nil, func(ctx context.Context, cfg *dbmail.Config) (*dbmail.Outbox, error) {
		queue, err := dbmail.New(ctx, cfg)
		opened = queue
		cancel()
		return queue, err
	}, func(context.Context, *dbmail.Outbox, *messaging.EmailProvider, *credentials.GenericCredential) (io.Closer, error) {
		t.Error("delivery started after command cancellation")
		return nil, errBackend
	})
	if !errors.Is(err, context.Canceled) || opened == nil || !errors.Is(opened.Validate(), dbmail.ErrUnavailable) {
		t.Fatal("cancelled worker did not dispose acquired queue", err)
	}
}

func TestSMTPWorkerCommandDoesNotStartAfterHandoffCancellation(t *testing.T) {
	checkSMTPWorkerCommandHandoffCancellation(t, &dbmail.Config{DynamoDB: testdynamo.Mock(t, nil), Name: "mail"})
}

func TestDynamoDBSMTPWorkerCommandDoesNotStartAfterHandoffCancellation(t *testing.T) {
	checkSMTPWorkerCommandHandoffCancellation(t, &dbmail.Config{DynamoDB: testdynamo.Config(t), Name: "mail"})
}

func checkSMTPWorkerCommandHandoffCancellation(t *testing.T, config *dbmail.Config) {
	t.Helper()
	transport := &messaging.EmailProvider{Name: "mail", Address: "127.0.0.1:1", Protocol: "smtp", Passwordless: true, SenderEmail: "sender@example.test"}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := runSMTPWorkerWith(ctx, config, transport, nil, dbmail.New,
		func(workerContext context.Context, queue *dbmail.Outbox, provider *messaging.EmailProvider, auth *credentials.GenericCredential) (io.Closer, error) {
			cancel()
			return dbmail.StartSMTPWorkerContext(workerContext, queue, provider, auth, nil)
		},
	)
	if !errors.Is(result, context.Canceled) {
		t.Fatal("delivery worker was started after context cancellation during handoff", result)
	}
}
