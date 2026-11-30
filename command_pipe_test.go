package dynamodb

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/greenpau/caddy-security-aws-dyndb/internal/testdynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/credentials"
	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch/pkg/authproxy"
)

const brokenPipeFixture = "AUTHCRUNCH_TEST_BROKEN_STDOUT"

func TestIssueAPIKeyCompensatesForBrokenStdout(t *testing.T) {
	if os.Getenv(brokenPipeFixture) == "unit" {
		client := new(fakeKey)
		backends := &commandBackends{keys: func(context.Context, *credentials.Config) (keyClient, error) {
			return client, nil
		}}
		err := runCommand(t.Context(), backends, os.Stdin, os.Stdout, "api-key", "issue")
		if err == nil || err.Error() != "key output failed and the key was revoked" || client.revoked == "" || !client.closed {
			fmt.Fprintln(os.Stderr, "failed to compensate for closed key output")
			os.Exit(1)
		}
		os.Exit(0)
	}
	runWithBrokenStdout(t, "TestIssueAPIKeyCompensatesForBrokenStdout", "unit")
}

func TestDynamoDBIssueAPIKeyRevokesAfterBrokenStdout(t *testing.T) {
	if os.Getenv(brokenPipeFixture) == "dynamodb" {
		var cfg dynamo.Config
		if json.Unmarshal([]byte(os.Getenv("AUTHCRUNCH_TEST_BROKEN_PIPE_DATABASE")), &cfg) != nil {
			fmt.Fprintln(os.Stderr, "invalid local DynamoDB configuration")
			os.Exit(1)
		}
		backends := &commandBackends{keys: func(ctx context.Context, selection *credentials.Config) (keyClient, error) {
			selection.DynamoDB = cfg
			client, err := credentials.New(ctx, selection)
			if err != nil {
				return nil, err
			}
			return &recordedKeyClient{
				Authenticator: client,
				folder:        os.Getenv("AUTHCRUNCH_TEST_BROKEN_PIPE_DIR"),
			}, nil
		}}
		err := runCommand(t.Context(), backends, os.Stdin, os.Stdout, "api-key", "issue", "--name", "api",
			"--realm", "staff", "--subject", "test", "--email", "a@example.test", "--roles", "authp/user")
		if err == nil || err.Error() != "key output failed and the key was revoked" {
			fmt.Fprintln(os.Stderr, "failed to revoke the DynamoDB key after closed output")
			os.Exit(1)
		}
		os.Exit(0)
	}

	config := testdynamo.Config(t)
	folder := t.TempDir()
	configJSON, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	runWithBrokenStdout(t, "TestDynamoDBIssueAPIKeyRevokesAfterBrokenStdout", "dynamodb",
		"AUTHCRUNCH_TEST_BROKEN_PIPE_DATABASE="+string(configJSON),
		"AUTHCRUNCH_TEST_BROKEN_PIPE_DIR="+folder,
	)
	key, err := os.ReadFile(filepath.Join(folder, "key"))
	if err != nil || len(key) != 43 {
		t.Fatal("fixture did not observe a valid previously issued key")
	}
	client, err := credentials.New(t.Context(), &credentials.Config{DynamoDB: config, Name: "api", Realm: "staff"})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.APIKeyAuthContext(t.Context(), &authproxy.Request{Realm: "staff", Secret: string(key)}); !errors.Is(err, credentials.ErrDenied) {
		t.Fatal("key remained authorized after output failure", err)
	}
}

type recordedKeyClient struct {
	*credentials.Authenticator
	folder string
}

func (c *recordedKeyClient) Issue(ctx context.Context, subject, email string, roles []string, expires time.Time) (string, error) {
	key, err := c.Authenticator.Issue(ctx, subject, email, roles, expires)
	if err != nil {
		return "", err
	}
	if err := c.APIKeyAuthContext(ctx, &authproxy.Request{Realm: "staff", Secret: key}); err != nil {
		return "", err
	}
	return key, os.WriteFile(filepath.Join(c.folder, "key"), []byte(key), 0600)
}

func runWithBrokenStdout(t *testing.T, testName, phase string, environment ...string) {
	t.Helper()
	readEnd, stdout, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_ = readEnd.Close()
	defer stdout.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, os.Args[0], "-test.run=^"+testName+"$")
	command.Env = append(os.Environ(), brokenPipeFixture+"="+phase)
	command.Env = append(command.Env, environment...)
	command.Stdout = stdout
	stderr := new(bytes.Buffer)
	command.Stderr = stderr
	if err := command.Run(); err != nil {
		t.Fatalf("closed-stdout subprocess exited before reporting revocation: %v %s", err, stderr)
	}
}
