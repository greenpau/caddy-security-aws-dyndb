package adapt

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	cfgutil "github.com/greenpau/go-authcrunch/pkg/util/cfg"
)

func TestDirectiveEncodingPreservesArguments(t *testing.T) {
	for _, args := range [][]string{
		{"namespace", "development"},
		{"namespace", "two  spaces"},
		{"namespace", "trailing nonbreaking space\u00a0"},
		{"namespace", "trailing tab\t"},
		{"record", `a literal "quoted" value`},
	} {
		encoded := EncodeDirective(args)
		decoded, err := cfgutil.DecodeArgs(encoded)
		if err != nil || !slices.Equal(args, decoded) {
			t.Fatalf("failed to preserve directive arguments %q: %q, %v", args, decoded, err)
		}
	}
}

func TestModuleDeclarationBoundaries(t *testing.T) {
	for _, test := range []struct {
		name  string
		input string
		want  string
	}{
		{"absent declaration", "", "expected DynamoDB module instance name"},
		{"empty name", "\" \" {\n table value\n}", "invalid DynamoDB module instance name"},
		{"extra header argument", "test extra {\n table value\n}", "invalid DynamoDB module instance name"},
		{"missing body", "test", "expected unquoted DynamoDB module block"},
		{"unterminated body", "test {\n table value", "unterminated DynamoDB module block"},
		{"nested body", "test {\n table value {\n  key sub\n }\n}", "nested DynamoDB module blocks"},
		{"quoted closing brace", "test {\n table value\n \"}\"\n}", "closing brace must be unquoted"},
		{"trailing argument after close", "test {\n table value\n} extra", "closing brace must end its line"},
		{"brace in argument", "test {\n table value }\n", "unexpected closing brace"},
	} {
		t.Run(test.name, func(t *testing.T) {
			received := false
			config, err := Parse(caddyfile.NewTestDispenser(test.input), func([]string) (*string, error) {
				received = true
				return nil, nil
			})
			if err == nil || !strings.Contains(err.Error(), test.want) || config != nil || received {
				t.Fatalf("invalid statement reached decoder or wrong error: %v", err)
			}
		})
	}
	const input = "test {\n record \"}\"\n}\nnext"
	config, err := Parse(caddyfile.NewTestDispenser(input), func(statements []string) (*string, error) {
		if len(statements) != 2 {
			t.Fatal("foreign directive reached backend parser")
		}
		value, err := cfgutil.DecodeArgs(statements[1])
		if err != nil || !slices.Equal(value, []string{"record", "}"}) {
			t.Fatal("quoted brace failed to round trip", err)
		}
		return &value[1], nil
	})
	if err != nil || config == nil || *config != "}" {
		t.Fatal("flat module configuration did not parse", err)
	}

	if _, err := Parse(caddyfile.NewTestDispenser("test {\n table value\n}"), func([]string) (*string, error) {
		return nil, errors.New("private backend parser context")
	}); err == nil || strings.Contains(err.Error(), "private") {
		t.Fatal("backend diagnostic escaped from adapter", err)
	}
}
