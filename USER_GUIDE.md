# Caddy Security with DynamoDB

This companion integrates DynamoDB backends with Caddy 2.11.7, Caddy Security,
and AuthCrunch. Build it into Caddy along with Caddy
Security. A single import registers these adapters and the `security-dynamodb`
administration command.

| Capability | Caddy module |
| --- | --- |
| API-key authenticator | `security.credential_authenticators.dynamodb` |
| Encrypted File Vault metadata in DynamoDB and ciphertext in S3 | `security.documents_stores.dynamodb` |
| Password identities | `security.identity_stores.dynamodb` |
| Application-issued browser tickets | `security.identity_providers.dynamodb` |
| Durable mail outbox | `security.messaging.dynamodb` |
| Upstream OAuth login transactions | `security.oauth_login_stores.dynamodb` |
| Portal refresh-token families | `security.refresh_stores.dynamodb` |
| Email-confirmed signup | `security.registration_workflows.dynamodb` |
| Configuration secrets | `security.secrets.dynamodb` |

The DynamoDB ticket module uses an implicit per-instance identity attachment.
Its pending requests and tickets remain shareable across matching instances.
Run the companion's outbox worker separately from Caddy's named SMTP delivery
path.

## Build Caddy

File Vault uses the named Documents store hooks in Caddy Security v1.8.0
and AuthCrunch v1.7.1. The companion uses the DynamoDB backend v1.2.0.

```sh
xcaddy build v2.11.7 \
  --with github.com/greenpau/caddy-security@v1.8.0 \
  --with github.com/greenpau/caddy-security-aws-dyndb@v1.2.0 \
  --output ./caddy-dynamodb

./caddy-dynamodb list-modules | grep -F .dynamodb
./caddy-dynamodb security-dynamodb --help
```

Pin compatible release tags with `--with module@version` for a reproducible build.

## Prepare DynamoDB

Create a single-region table with string partition key `pk` and string sort
key `sk`. Assign the runtime an AWS identity with the table permissions
needed for each configured category. Use the AWS SDK credential chain and
configure the region in the block or through `AWS_REGION` or an AWS profile.
Use a dedicated table where you need IAM isolation.

Read the [Go user guide](https://github.com/greenpau/go-authcrunch-aws-dyndb/blob/v1.2.0/USER_GUIDE.md)
for the table creation and IAM policy commands, data protection, TTL, and
recovery. TTL can be enabled on `expires_at` for physical expiration cleanup.
The application checks deadlines independently of DynamoDB TTL.

Every backend block accepts these settings.

| Directive | Meaning |
| --- | --- |
| `table <name>` | Required existing DynamoDB table |
| `namespace <name>` | Deployment scope, defaults to `authcrunch` |
| `region <region>` | AWS SDK region override |
| `endpoint <url>` | Trusted HTTPS endpoint that serves DynamoDB directly, or numeric loopback HTTP for DynamoDB Local |
| `timeout <duration>` | Operation timeout, defaults to `5s`, valid from `1ms` to `1m` |

Use matching table, namespace, instance name, and realm or record as
applicable in the configuration and provisioning commands. Configuration is
literal after Caddyfile lexical expansion. Put a value containing spaces in
quotes. Each setting accepts one occurrence. Native JSON uses the same
category fields with a `dynamodb` object for table settings. Caddy's JSON
adapter outputs `dynamodb.timeout` as an integer in nanoseconds. Use
`caddy-dynamodb adapt --config Caddyfile --adapter caddyfile --pretty` to
generate native configuration. Validate before replacing the current service.

## File Vault with DynamoDB and S3

Create the DynamoDB table and a private S3 general-purpose bucket. Give Caddy
an AWS role with access to both resources. The Go user guide describes the S3
permissions, encryption, backup requirements, and the lifecycle rules needed
to preserve zero-byte retirement markers.
[Provision File Vault storage](https://github.com/greenpau/go-authcrunch-aws-dyndb/blob/v1.2.0/USER_GUIDE.md#file-vault-with-dynamodb-and-s3)

Add one `documents store` declaration for the portal. Select it with
`documents api store`, set the browser's exact HTTPS origin, and use the same
base path in the route. This example uses a DynamoDB identity store in the
`staff` realm. Use browser login with a current portal session.

```caddyfile
{
    security {
        identity store dynamodb accounts {
            table authcrunch-prod
            region us-east-1
            realm staff
        }
        documents store staff-vault {
            driver dynamodb
            table authcrunch-prod
            namespace production
            region us-east-1
            s3_bucket example-private-vault
            s3_region us-east-1
            s3_prefix staff
            s3_expected_bucket_owner 123456789012
        }
        authentication portal staff {
            enable identity store accounts
            crypto key sign-verify {$AUTHCRUNCH_SIGNING_KEY}
            enable documents api
            documents api store staff-vault
            documents api public origin https://auth.example.com
            documents api base path /auth
            documents api realms staff
        }
    }
}

auth.example.com {
    route /auth/* {
        authenticate with staff at /auth
    }
}
```

Check the installed module with `caddy list-modules`, then run
`caddy adapt --config Caddyfile --validate`. The adapter writes the named
module into `apps.security.documents_stores` with `driver`, `name`,
`dynamodb`, and `s3` fields. `s3_timeout` defaults to `10s` and `s3_prefix`
defaults to `authcrunch-documents`. Keep the bucket, prefix, portal name, public
origin, mount and quota settings stable for that vault.

## Password login, signup and protected API

This example uses the `authcrunch-prod` table in `us-east-1`. Replace the site
name and public origin with your HTTPS deployment. Provision the signing
record before starting the host. The mail queue needs a worker for real
delivery. Remove `enable user registration signup` and the workflow
declaration if signup should be closed.

Signup checks the 45-minute confirmation deadline independently of DynamoDB
TTL. Enable TTL on `expires_at` to remove expired password verifiers and
confirmation-code digests for new signups. The registration IDs still count
toward the lifetime history limit. Upgrade all Caddy instances sharing the
workflow before accepting new signups. The new backend can read older pending
records with inline proof during the transition.

```caddyfile
{
    security {
        secrets dynamodb signing {
            table authcrunch-prod
            region us-east-1
            record signing-v1
        }
        identity store dynamodb accounts {
            table authcrunch-prod
            region us-east-1
            realm staff
        }
        messaging dynamodb provider notifications {
            table authcrunch-prod
            region us-east-1
        }
        user registration dynamodb signup {
            table authcrunch-prod
            region us-east-1
            identity_store accounts
            realm staff
            email_provider notifications
            public_origin https://auth.example.com
            base_path /auth
        }
        credential authenticator dynamodb api_keys {
            table authcrunch-prod
            region us-east-1
            realm staff
        }
        authentication portal portal {
            enable identity store accounts
            enable user registration signup
            crypto key sign-verify secrets:signing:key
        }
        authorization policy api {
            crypto key verify secrets:signing:key
            validate bearer header
            with api key auth portal api_keys realm staff
            allow roles authp/user
            disable auth redirect
            enable strip token
        }
    }
}

https://auth.example.com {
    route /auth* {
        authenticate with portal
    }
    route /api/* {
        authorize with api
        respond "authorized"
    }
}
```

The CLI receives secret JSON, account passwords, and existing API-key values
over standard input. Secret JSON must be a single object with unique keys at
every level and valid Unicode escapes. The first secret in an empty namespace
requires `dynamodb:Query` so the command can verify quota metadata against
stored records. The output of API-key issuance contains
the new key. Use a protected output destination. If output fails, including
when a downstream pipe closes, the command attempts to revoke the issued key
and reports whether revocation was confirmed. Revocation uses one configured
DynamoDB timeout for the key lookup and conditional deletion.

```sh
# signing.json contains a JSON object with a strong signing key at "key".
./caddy-dynamodb security-dynamodb secret put \
  --table authcrunch-prod --region us-east-1 --name signing --record signing-v1 \
  < signing.json

./caddy-dynamodb security-dynamodb identity create \
  --table authcrunch-prod --region us-east-1 --name accounts --realm staff \
  --username alice --email alice@example.com --roles authp/user \
  < alice-password.txt

(
  umask 077
  ./caddy-dynamodb security-dynamodb api-key issue \
    --table authcrunch-prod --region us-east-1 --name api_keys --realm staff \
    --subject automation --email automation@example.com --roles authp/user \
    --lifetime 24h > automation.key
)

./caddy-dynamodb security-dynamodb api-key revoke \
  --table authcrunch-prod --region us-east-1 --name api_keys --realm staff \
  < automation.key
```

The identity command also supports `set-password`, `roles`, `enable`,
`disable`, and `delete` with the exact username and email. The secret command
supports `delete`. Reconcile an uncertain write before retrying it. All
credentials and protected input files should be readable only by their
intended handlers.

If a stopped runtime left an identity operation locked, stop and fence all
runtimes using that account store before recovering it. Run
`security-dynamodb identity recover-lock --fenced` with the store, realm,
username, and email flags. Reconcile prior writes before bringing the
service back.

Call the protected API with the `X-API-Key` and `X-Auth-Realm` headers. Use
the configured realm as the latter value. API-key revocation is visible
without a Caddy reload. Remove API-key headers and ticket callback query
credentials from logging and tracing if those integrations are enabled.

Secrets are resolved from one typed record snapshot at successful startup or
reload. The syntax is `secrets:<manager>:<top-level-field>`. Fields such as
signing keys require a nonempty string. Rotate a signing secret with
`secret put`, then reload to adopt it. A failed candidate leaves a running
stateless configuration in service. Root-state deployments use the planned
stop and restart procedure below.

## Deliver the outbox

Run the worker under a service manager with the configured queue and a
provider-specific sender. Startup rejects a missing or zero shared counter
when pending work exists in that queue. Supply `DYNAMODB_SMTP_USERNAME` and
`DYNAMODB_SMTP_PASSWORD` through the worker's service environment when
SMTP authentication is required.

```sh
./caddy-dynamodb security-dynamodb smtp-worker \
  --table authcrunch-prod --region us-east-1 --name notifications \
  --address smtp.example.com:465 --sender auth@example.com
```

The default protocol is `smtps`. For an unauthenticated numeric loopback
relay, use `--protocol smtp --passwordless`. Use `--passwordless` with
SMTPS for a TLS relay that does not require login. An optional `--bcc`
list adds SMTP envelope recipients, who receive the full notification
including any account confirmation code. SIGINT or SIGTERM cancels the
worker's claims and SMTP connection. The worker can still acknowledge mail
already accepted by the relay. The worker waits at most one second for the
SMTP QUIT response after acceptance. It uses a lease to recover from interruption.
Delivery is at least once.

## Upstream OAuth and login tickets

Declare a named OAuth transaction store inside `security` and add
`login store pending namespace production` to the upstream OAuth provider.

```caddyfile
oauth login store dynamodb pending {
    table authcrunch-prod
    region us-east-1
    capacity 10000
}
```

Use the same DynamoDB namespace, transaction namespace, and normalized OAuth
provider configuration on replicas that exchange callbacks. The shared store
holds pending state, browser binding, nonce and PKCE evidence. Each claim,
completion, and cancellation shares one DynamoDB timeout across its reads and
writes. General portal state and OAuth provider tokens retain their existing
owners. The provider
must point to the correct public callback. [Caddy Security OAuth login
storage](https://github.com/greenpau/caddy-security/blob/0d208cb9a383da9484972c35b8c20eb11f892673/.codex/skills/configuration-oauth-providers/references/shared-login-storage.md)

For ticket sign-in, add a provider and select it in the portal with
`enable identity provider application`.

```caddyfile
identity provider dynamodb application {
    table authcrunch-prod
    region us-east-1
    realm application
    public_origin https://auth.example.com
    issuer_url https://app.example.com/login
    base_path /auth
    cookie_name APP_TICKET_BINDING
}
```

Mount the portal at that base path. Use browser-canonical HTTPS host and port
spelling in both URLs and omit the default port `443`. The issuer authenticates its user first
and then calls the Go `ticket.Provider.Issue` API with trusted identity
claims. Give issuer and host the same ticket configuration. Ticket issuance
and redemption share one DynamoDB timeout across their reads and writes.
Any local attachment remains bounded by the active callback and the ticket's
expiration. Keep the callback, ticket, state, and browser binding out of logs. Point the return
to the issuer's configured `CallbackURL()`. The [Go ticket
instructions](https://github.com/greenpau/go-authcrunch-aws-dyndb/blob/main/USER_GUIDE.md#application-issued-tickets-and-upstream-oauth)
cover the protocol and persistence boundaries.

## External refresh storage

Put these declarations inside `security`. Add the portal fragment to the
portal itself. The root state directory must be private, and each portal's
limits must match the selected store. The root state directory owns the
persisted namespace and generation configuration. Plan a drained stop and
restart for persistent-configuration changes.

```caddyfile
state {
    directory /var/lib/authcrunch/runtime
}
token refresh store dynamodb sessions {
    table authcrunch-prod
    region us-east-1
    max_sessions 10000
    max_rotations 1024
}
```

```caddyfile
token refresh {
    store sessions
    realms staff
    public origin https://auth.example.com
    base path /auth
    max sessions 10000
    max rotations 1024
}
```

The storage selection persists token families, rotations and replay state
for the selected root. Keep the root state and verify the configured
identity authority across restarts. A newly constructed DynamoDB password
identity handle starts a new authentication epoch and requires a fresh
login for that identity evidence. Sharing a table does not merge the
namespaces of independent Caddy state directories. [Caddy Security
refresh storage](https://github.com/greenpau/caddy-security/blob/0d208cb9a383da9484972c35b8c20eb11f892673/.codex/skills/configuration-authentication/references/refresh-storage.md)

See the [developer guide](DEVELOPER.md) for testing, CI, and releases.
