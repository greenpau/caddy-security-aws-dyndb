// Package dynamodb registers all Caddy Security DynamoDB companion modules.
package dynamodb

import (
	_ "github.com/greenpau/caddy-security-aws-dyndb/plugins/credential-authenticators"
	_ "github.com/greenpau/caddy-security-aws-dyndb/plugins/documents-storage"
	_ "github.com/greenpau/caddy-security-aws-dyndb/plugins/identity-stores"
	_ "github.com/greenpau/caddy-security-aws-dyndb/plugins/messaging"
	_ "github.com/greenpau/caddy-security-aws-dyndb/plugins/oauth-login-storage"
	_ "github.com/greenpau/caddy-security-aws-dyndb/plugins/refresh-storage"
	_ "github.com/greenpau/caddy-security-aws-dyndb/plugins/registration-workflows"
	_ "github.com/greenpau/caddy-security-aws-dyndb/plugins/secrets"
	_ "github.com/greenpau/caddy-security-aws-dyndb/plugins/ticket-provider"
)
