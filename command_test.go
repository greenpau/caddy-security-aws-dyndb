package dynamodb

import (
	"bytes"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func TestPrivateCommandInputs(t *testing.T) {
	for _, tc := range []struct {
		input string
		limit int64
		want  string
	}{
		{"secret\r\n", 6, "secret"},
		{" secret ", 8, " secret "},
		{"secret\n\n", 6, ""},
		{"", 6, ""},
		{"1234567", 6, ""},
	} {
		cmd := &cobra.Command{}
		cmd.SetIn(strings.NewReader(tc.input))
		got, err := readLine(cmd, tc.limit)
		if got != tc.want || (err != nil) != (tc.want == "") {
			t.Errorf("unexpected result for input of length %d: %v", len(tc.input), err)
		}
	}
	for _, args := range [][]string{
		{"api-key", "issue", "--lifetime", "private-marker"},
		{"secret", "put", "private-marker"},
		{"identity", "set-password", "--private-marker"},
		{"identity", "recover-lock", "--username", "alice"},
		{"secret", "put"},
	} {
		root := &cobra.Command{Use: "security-dynamodb", SilenceErrors: true}
		setupCommand(root)
		root.SetArgs(args)
		root.SetIn(strings.NewReader(`{"key":"private-marker"} extra`))
		out := new(bytes.Buffer)
		root.SetOut(out)
		root.SetErr(out)
		if err := root.Execute(); err == nil || strings.Contains(err.Error()+out.String(), "private-marker") {
			t.Fatal("invalid input accepted or echoed")
		}
	}
}
