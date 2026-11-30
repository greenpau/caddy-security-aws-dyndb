# Develop the Caddy Security DynamoDB companion

For Caddy builds, configuration, and provisioning, see the [user guide](USER_GUIDE.md).

## Local development and CI

Run these commands from the companion checkout to use the published backend
version pinned in `go.mod`.

```sh
GOWORK=off go mod download
GOWORK=off make version-check test-tools test-unit
```

### Develop against a local backend checkout

Use an ignored Go workspace when developing unreleased backend changes in the
sibling checkout. Adjust the version in the replacement to match `go.mod`.

```sh
mkdir -p tmp
(
  cd tmp
  GOWORK=off go work init .. ../../go-authcrunch-aws-dyndb
  GOWORK="$PWD/go.work" go work edit \
    -replace=github.com/greenpau/go-authcrunch-aws-dyndb@v1.1.1=../../go-authcrunch-aws-dyndb
)
export GOWORK="$PWD/tmp/go.work"
make version-check
make test-tools
make test-unit
```

To build Caddy against both local checkouts, run this from the companion
repository.

```sh
GOWORK=off xcaddy build v2.11.7 \
  --with github.com/greenpau/caddy-security@v1.7.0 \
  --with "github.com/greenpau/caddy-security-aws-dyndb=$PWD" \
  --replace "github.com/greenpau/go-authcrunch-aws-dyndb=$PWD/../go-authcrunch-aws-dyndb" \
  --output ./caddy-dynamodb
```

### Run end-to-end tests

Start the same DynamoDB Local image that CI uses. The in-memory database
is discarded when the container stops.

```sh
docker run --rm --name authcrunch-dynamodb-test \
  --publish 127.0.0.1:8000:8000 \
  amazon/dynamodb-local:3.3.2@sha256:6ada631ec7aa5fc83446855eb17233e3dad184fec47477e8140c6c569cfe0c86 \
  -jar DynamoDBLocal.jar -inMemory -sharedDb -disableTelemetry
```

The fixture creates and deletes separate tables at a numeric loopback
endpoint using synthetic credentials.

```sh
AWS_ACCESS_KEY_ID=local AWS_SECRET_ACCESS_KEY=local \
  DYNAMODB_TEST_ENDPOINT=http://127.0.0.1:8000 \
  make test-e2e
```

Unit tests verify Caddyfile adaptation and native module loading. Integration
tests exercise the installed host's TLS routes and published plugin interfaces,
including provisioning, revocation, secret reload, browser tickets, signup,
OAuth transaction storage, and refresh storage.

`make test-unit` uses the pinned `tested` tool and requires weighted Go
statement coverage above 95% across production packages. It unsets
`DYNAMODB_TEST_ENDPOINT`, so the unit score excludes DynamoDB Local journeys.
`make test-e2e` runs the full suite with DynamoDB Local enabled and produces
its own coverage report. Test fixture helper packages are outside both
profiles. `make ci-check` runs version validation, release fixtures, vet, and
both suites. Its `make check-bundle` step compiles Caddy and checks every DynamoDB
module ID and the operator command on the resulting binary.

Open `.coverage/unit/index.html` or `.coverage/e2e/index.html` for annotated
source coverage and test results. GitHub Actions uploads both reports with
raw coverage, JSON, and JUnit evidence for 14 days. The artifact names include
the module version read by `versioned` and the tested Git commit.

CI uses the published backend from `go.mod` and checks the linked module
version in the compiled Caddy bundle.


## Maintainer releases

Use a full, clean `main` checkout that contains `origin/main`. Clear any
`assume-unchanged` or `skip-worktree` entries before running release targets.
The release gate reads the original Git tree. If your local status looks clean
and the gate reports edits, check `git --no-replace-objects status --short`.
Start DynamoDB Local with the test settings above. Run `make release-git-check`
to verify the branch, version, and module dependencies.

Publish the [Go backend](https://github.com/greenpau/go-authcrunch-aws-dyndb)
first. Set its released tag in the companion's `go.mod`. Resolve it and
commit the dependency checksums with `GOWORK=off go mod tidy` before the
companion release. Local workspaces are for development.

| Target | Effect |
| --- | --- |
| `make initial-release` | Publish the existing `VERSION` for the first release |
| `make release` | Validate and publish the next patch version |
| `make minor-release` | Validate and publish the next minor version |
| `make release-push` | Recheck a prepared release and retry its atomic push when needed |

Each release runs `make ci-check` before pushing `main` and its annotated
tag together. GitHub Actions repeats the test gate and verifies the exact
annotated tag before GoReleaser publishes release notes, a tagged source
archive, and its SHA-256 checksum. The tag is the version used by Go and
xcaddy.

Use `make test-release` to rehearse versioning, tagging, and push recovery
against disposable local repositories. Install GoReleaser v2.18.1 on
`PATH` to include the archive and checksum test. If a real push fails, compare
local and remote refs before retrying. `make release-push` reuses the exact prepared
tag and verifies its commit is on `origin/main`. If only the tag arrived, the
command validates and advances `origin/main`. Rerun the existing tag's Release
workflow after that repair or after a GitHub publication failure.
