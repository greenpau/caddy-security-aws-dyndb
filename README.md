# Caddy Security DynamoDB plugins

AWS DynamoDB backends for Caddy Security authentication, authorization, and
account management. Import the module in a Caddy build alongside
`github.com/greenpau/caddy-security` to register all eight companions.

[USER_GUIDE.md](USER_GUIDE.md) covers building Caddy, configuration and
provisioning. The [Go backend module](https://github.com/greenpau/go-authcrunch-aws-dyndb)
owns the database contracts and Go APIs.

[DEVELOPER.md](DEVELOPER.md) covers local development, the `tested` coverage
gate, the DynamoDB Local suite, and releases.

## Reporting issues

Submit issues for this project in the [Caddy Security issue tracker](https://github.com/greenpau/caddy-security/issues).
