package testdynamo

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
)

// Mock serves the AWS JSON responses needed to exercise adapter construction.
// Queries observe empty partitions. Seeded values are available by point read.
// The mock does not simulate transactions, expiry, or contention.
func Mock(t testing.TB, secrets map[string]any) dynamo.Config {
	t.Helper()
	t.Setenv("AWS_ACCESS_KEY_ID", "local")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "local")
	t.Setenv("AWS_SESSION_TOKEN", "")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-amz-json-1.0")
		switch r.Header.Get("X-Amz-Target") {
		case "DynamoDB_20120810.DescribeTable":
			fmt.Fprint(w, `{"Table":{"TableStatus":"ACTIVE","AttributeDefinitions":[{"AttributeName":"pk","AttributeType":"S"},{"AttributeName":"sk","AttributeType":"S"}],"KeySchema":[{"AttributeName":"pk","KeyType":"HASH"},{"AttributeName":"sk","KeyType":"RANGE"}]}}`)
		case "DynamoDB_20120810.GetItem":
			var request struct {
				Key map[string]map[string]string
			}
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Error("mock received invalid GetItem input", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if value, ok := secrets[request.Key["sk"]["S"]]; ok {
				body, err := json.Marshal(value)
				if err != nil {
					t.Error(err)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"Item": map[string]any{
					"pk": request.Key["pk"], "sk": request.Key["sk"], "rev": map[string]string{"S": "mock-revision"},
					"data": map[string][]byte{"B": body},
				}})
				return
			}
			fmt.Fprint(w, "{}")
		case "DynamoDB_20120810.Query":
			var request struct {
				ConsistentRead bool
				Limit          int
			}
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil || !request.ConsistentRead || request.Limit != 1 {
				t.Error("mock received unexpected constructor Query input", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			fmt.Fprint(w, `{"Items":[]}`)
		case "DynamoDB_20120810.TransactWriteItems":
			fmt.Fprint(w, "{}")
		default:
			t.Error("unexpected mock operation", r.Header.Get("X-Amz-Target"))
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	t.Cleanup(server.Close)
	return dynamo.Config{Table: "adapter-test", Namespace: "unit", Region: "us-east-1", Endpoint: server.URL, Timeout: 2 * time.Second}
}
