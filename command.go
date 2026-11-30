package dynamodb

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	caddycmd "github.com/caddyserver/caddy/v2/cmd"
	"github.com/greenpau/go-authcrunch-aws-dyndb/credentials"
	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/identitystore"
	"github.com/greenpau/go-authcrunch-aws-dyndb/secrets"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

func init() {
	caddycmd.RegisterCommand(caddycmd.Command{
		Name:      "security-dynamodb",
		Short:     "Provision DynamoDB-backed Caddy Security data and deliver queued email",
		CobraFunc: setupCommand,
	})
}

type connection struct {
	dynamo.Config
	name string
}

type secretClient interface {
	Put(context.Context, map[string]any) error
	Delete(context.Context) error
	Close() error
}

type keyClient interface {
	Issue(context.Context, string, string, []string, time.Time) (string, error)
	Revoke(context.Context, string) error
	Close() error
}

type identityClient interface {
	Create(context.Context, *identitystore.Account, string) (map[string]any, error)
	SetPassword(context.Context, string, string, string) error
	OverwriteUserRoles(string, string, []string) (map[string]any, error)
	EnableUser(string, string) error
	DisableUser(string, string) error
	DeleteUser(string, string) error
	RecoverAbandonedLock(context.Context, string, string) error
	Close() error
}

type commandBackends struct {
	secrets  func(context.Context, *secrets.Config) (secretClient, error)
	keys     func(context.Context, *credentials.Config) (keyClient, error)
	identity func(context.Context, *identitystore.Config) (identityClient, error)
	worker   workerBackend
}

func setupCommand(root *cobra.Command) {
	setupCommandWith(root, commandBackends{
		secrets: func(ctx context.Context, cfg *secrets.Config) (secretClient, error) {
			return secrets.New(ctx, cfg)
		},
		keys: func(ctx context.Context, cfg *credentials.Config) (keyClient, error) {
			return credentials.New(ctx, cfg)
		},
		identity: func(ctx context.Context, cfg *identitystore.Config) (identityClient, error) {
			return identitystore.New(ctx, cfg)
		},
		worker: runSMTPWorker,
	})
}

func setupCommandWith(root *cobra.Command, backends commandBackends) {
	root.SilenceUsage = true
	root.SetFlagErrorFunc(func(cmd *cobra.Command, _ error) error {
		return fmt.Errorf("invalid flags for %s", cmd.CommandPath())
	})
	root.Args = noArgs
	root.RunE = func(cmd *cobra.Command, _ []string) error { return cmd.Help() }
	var db connection
	flags := root.PersistentFlags()
	flags.StringVar(&db.Table, "table", "", "DynamoDB table name")
	flags.StringVar(&db.Namespace, "namespace", "", "Deployment namespace")
	flags.StringVar(&db.Region, "region", "", "AWS region")
	flags.StringVar(&db.Endpoint, "endpoint", "", "Explicit DynamoDB endpoint")
	flags.DurationVar(&db.Timeout, "timeout", 0, "DynamoDB operation timeout")
	flags.StringVar(&db.name, "name", "", "Backend instance name")
	root.AddCommand(secretCommands(&db, backends.secrets), keyCommands(&db, backends.keys), identityCommands(&db, backends.identity), workerCommand(&db, backends.worker))
}

func noArgs(_ *cobra.Command, args []string) error {
	if len(args) != 0 {
		return errors.New("unexpected command arguments")
	}
	return nil
}

func group(name, summary string) *cobra.Command {
	return &cobra.Command{Use: name, Short: summary, Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return cmd.Help() }}
}

func readInput(cmd *cobra.Command, limit int64) ([]byte, error) {
	reader := cmd.InOrStdin()
	if file, ok := reader.(*os.File); ok && term.IsTerminal(int(file.Fd())) {
		return nil, errors.New("provide private input through standard input")
	}
	data, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil || len(data) == 0 || int64(len(data)) > limit {
		return nil, errors.New("invalid standard input")
	}
	return data, nil
}

func readLine(cmd *cobra.Command, limit int64) (string, error) {
	data, err := readInput(cmd, limit+2)
	if err != nil {
		return "", err
	}
	value := strings.TrimSuffix(string(data), "\n")
	if len(value) != len(data) {
		value = strings.TrimSuffix(value, "\r")
	}
	if value == "" || int64(len(value)) > limit || !utf8.ValidString(value) {
		return "", errors.New("invalid standard input")
	}
	return value, nil
}

func secretCommands(db *connection, backend func(context.Context, *secrets.Config) (secretClient, error)) *cobra.Command {
	root := group("secret", "Provision or delete a bound secret record")
	var record string
	root.PersistentFlags().StringVar(&record, "record", "", "Exact secret record name")
	open := func(ctx context.Context) (secretClient, error) {
		return backend(ctx, &secrets.Config{DynamoDB: db.Config, Name: db.name, Record: record})
	}
	root.AddCommand(&cobra.Command{
		Use: "put", Short: "Replace the record using a JSON object from standard input", Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			data, err := readInput(cmd, 64*1024)
			if err != nil {
				return err
			}
			value, err := secrets.DecodeRecord(data)
			if err != nil {
				return err
			}
			client, err := open(cmd.Context())
			if err != nil {
				return err
			}
			defer client.Close()
			return client.Put(cmd.Context(), value)
		},
	}, &cobra.Command{
		Use: "delete", Short: "Delete the bound record", Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			client, err := open(cmd.Context())
			if err != nil {
				return err
			}
			defer client.Close()
			return client.Delete(cmd.Context())
		},
	})
	return root
}

func keyCommands(db *connection, backend func(context.Context, *credentials.Config) (keyClient, error)) *cobra.Command {
	root := group("api-key", "Issue or revoke a realm-bound API key")
	var realm, subject, email string
	var roles []string
	var lifetime time.Duration
	root.PersistentFlags().StringVar(&realm, "realm", "", "API-key realm")
	open := func(ctx context.Context) (keyClient, error) {
		return backend(ctx, &credentials.Config{DynamoDB: db.Config, Name: db.name, Realm: realm})
	}
	issue := &cobra.Command{
		Use: "issue", Short: "Issue an API key and print it once to standard output", Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			auth, err := open(cmd.Context())
			if err != nil {
				return err
			}
			defer auth.Close()
			key, err := auth.Issue(cmd.Context(), subject, email, roles, time.Now().Add(lifetime))
			if err != nil {
				return err
			}
			// Keep a closed stdout from terminating the process before revocation.
			brokenPipe := make(chan os.Signal, 1)
			signal.Notify(brokenPipe, syscall.SIGPIPE)
			defer signal.Stop(brokenPipe)
			if _, err := fmt.Fprintln(cmd.OutOrStdout(), key); err != nil {
				ctx, cancel := context.WithTimeout(context.WithoutCancel(cmd.Context()), time.Minute)
				defer cancel()
				if auth.Revoke(ctx, key) != nil {
					return errors.New("key output failed and revocation is uncertain")
				}
				return errors.New("key output failed and the key was revoked")
			}
			return nil
		},
	}
	issue.Flags().StringVar(&subject, "subject", "", "Authenticated subject")
	issue.Flags().StringVar(&email, "email", "", "Subject email address")
	issue.Flags().StringSliceVar(&roles, "roles", nil, "Comma-separated roles")
	issue.Flags().DurationVar(&lifetime, "lifetime", time.Hour, "API key lifetime, up to 720h")
	root.AddCommand(issue, &cobra.Command{
		Use: "revoke", Short: "Revoke the API key read from standard input", Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			key, err := readLine(cmd, 43)
			if err != nil {
				return err
			}
			auth, err := open(cmd.Context())
			if err != nil {
				return err
			}
			defer auth.Close()
			return auth.Revoke(cmd.Context(), key)
		},
	})
	return root
}

type identityAction struct {
	name     string
	summary  string
	password bool
	roles    bool
	run      func(context.Context, identityClient, identitystore.Account, string) error
}

func identityCommands(db *connection, backend func(context.Context, *identitystore.Config) (identityClient, error)) *cobra.Command {
	root := group("identity", "Manage a DynamoDB password identity")
	var realm, username, email string
	persistent := root.PersistentFlags()
	persistent.StringVar(&realm, "realm", "", "Identity store realm")
	persistent.StringVar(&username, "username", "", "Account username")
	persistent.StringVar(&email, "email", "", "Account email address")
	actions := []identityAction{
		{name: "create", summary: "Create an account using a password from standard input", password: true, roles: true,
			run: func(ctx context.Context, store identityClient, account identitystore.Account, password string) error {
				_, err := store.Create(ctx, &account, password)
				return err
			}},
		{name: "set-password", summary: "Replace a password using standard input", password: true,
			run: func(ctx context.Context, store identityClient, account identitystore.Account, password string) error {
				return store.SetPassword(ctx, account.Username, account.Email, password)
			}},
		{name: "roles", summary: "Replace all account roles", roles: true,
			run: func(_ context.Context, store identityClient, account identitystore.Account, _ string) error {
				_, err := store.OverwriteUserRoles(account.Username, account.Email, account.Roles)
				return err
			}},
		{name: "enable", summary: "Enable an account",
			run: func(_ context.Context, store identityClient, account identitystore.Account, _ string) error {
				return store.EnableUser(account.Username, account.Email)
			}},
		{name: "disable", summary: "Disable an account",
			run: func(_ context.Context, store identityClient, account identitystore.Account, _ string) error {
				return store.DisableUser(account.Username, account.Email)
			}},
		{name: "delete", summary: "Delete an account",
			run: func(_ context.Context, store identityClient, account identitystore.Account, _ string) error {
				return store.DeleteUser(account.Username, account.Email)
			}},
	}
	for _, action := range actions {
		var account identitystore.Account
		cmd := &cobra.Command{Use: action.name, Short: action.summary, Args: noArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				var password string
				if action.password {
					var err error
					password, err = readLine(cmd, 72)
					if err != nil {
						return err
					}
				}
				store, err := backend(cmd.Context(), &identitystore.Config{DynamoDB: db.Config, Name: db.name, Realm: realm})
				if err != nil {
					return err
				}
				defer store.Close()
				account.Username, account.Email = username, email
				return action.run(cmd.Context(), store, account, password)
			}}
		if action.roles {
			cmd.Flags().StringSliceVar(&account.Roles, "roles", nil, "Comma-separated roles")
			_ = cmd.MarkFlagRequired("roles")
		}
		if action.name == "create" {
			cmd.Flags().StringVar(&account.Name, "full-name", "", "Account display name")
		}
		root.AddCommand(cmd)
	}
	var fenced bool
	recoverLock := &cobra.Command{
		Use: "recover-lock", Short: "Recover an interrupted account operation after fencing all runtimes", Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !fenced {
				return errors.New("stop and fence all previous account runtimes before using --fenced")
			}
			store, err := backend(cmd.Context(), &identitystore.Config{DynamoDB: db.Config, Name: db.name, Realm: realm})
			if err != nil {
				return err
			}
			defer store.Close()
			return store.RecoverAbandonedLock(cmd.Context(), username, email)
		},
	}
	recoverLock.Flags().BoolVar(&fenced, "fenced", false, "Confirm all previous account runtimes have stopped and cannot finish a write")
	root.AddCommand(recoverLock)
	return root
}
