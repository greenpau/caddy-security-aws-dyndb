---
name: testing-and-ci
description: Validate Caddy DynamoDB adaptation, module loading, TLS host behavior, command inputs and compiled bundle integration.
---

# Testing and CI

Test the published backend in `go.mod` with `GOWORK=off` for release
qualification. Use the [developer guide](../../../DEVELOPER.md) when a local
workspace is needed for unreleased work. Run `make test-unit` with the pinned
`go tool tested` runner. It unsets `DYNAMODB_TEST_ENDPOINT` and enforces weighted unit
statement coverage above 95%. Count every production Go package, including
adapters and command logic. The dedicated `internal/testdynamo`,
`internal/tests3`, and `internal/testunit` packages contain test fixtures and stay outside the
coverage denominator. A synthetic DynamoDB service response lets unit tests
exercise storage contracts without the DynamoDB Local process.

Run `make test-e2e` with a numeric loopback `DYNAMODB_TEST_ENDPOINT` and
synthetic AWS credentials `local` / `local`. It runs the full race-enabled
suite, including actual DynamoDB Local and TLS journeys. `make ci-check` runs
version validation, `make test-release`, and `go vet` before both test runs
and checks the compiled bundle afterward. The unit gate uses the unit profile.

CI checks `.goreleaser.yaml` with the pinned release executable. Use that
executable on `PATH` when running `make test-release` locally to exercise the
tagged source archive and its checksum in a disposable Git repository.

GitHub Actions uploads the two tested evidence bundles independently, including
coherent reports from failed tests or a missed coverage target. Find them
locally in `.coverage/unit` and `.coverage/e2e`. Start with `index.html`,
`summary.json`, or the authoritative `run.json`. Use synthetic credentials
and claims in all test fixtures because raw evidence and annotated source are
included.

Use `make check-bundle` to build the complete Caddy command, verify all
registered module IDs, and run `security-dynamodb --help`. GitHub Actions
uses `go version -m` to verify the linked Caddy, Caddy Security, AuthCrunch,
and DynamoDB backend versions. Use xcaddy to qualify builds with other modules.

Exercise pure Caddyfile adaptation and strict native loading before starting
a runtime. Include a real TLS host route for integration changes, separately
checking private input handling and lifecycle behavior. DynamoDB Local tests
provision isolated tables and must never call a live AWS service. Confirm
behavior after backend or Caddy toolchain version changes before changing
compatibility claims.
File Vault TLS tests use the versioned S3 protocol fixture for signed conditional
writes, checksum reads and exact version cleanup.
