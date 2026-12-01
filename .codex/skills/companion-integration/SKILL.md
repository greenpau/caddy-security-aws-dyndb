---
name: companion-integration
description: Maintain DynamoDB Caddy module IDs, typed factory handoffs, secret snapshots, CLI input and lifecycle limits in this companion.
---

# Companion Integration

The root package blank-imports all companion categories. A category package registers
one module with driver `dynamodb`; [the user guide](../../../USER_GUIDE.md) lists
the authoritative IDs and directives. Keep these IDs separate from configured
names, realms, table names, and namespaces. The companion needs the stock
`github.com/greenpau/caddy-security` app in the same Caddy binary.

Caddyfile adaptation collects a full flat block with `internal/adapt.Parse`,
adds the name from the header, and delegates to the backend parser. Pure
validation and descriptor derivation share the same backend Config as
construction. OAuth and refresh factories freeze their descriptor and
configuration before the host creates a runtime. Runtime ownership belongs
to the host, including when setup cancellation ends. Cleanup drains consumers
before disposal. Preserve the exact runtime interface and reject typed-nil
results on error. The messaging factory must withhold its provider when the Go
backend rejects the persisted queue metadata, including missing metadata with
pending work in the configured queue.

Secrets read a coherent startup snapshot. Pass detached types to Caddy and
expose the configured manager name as metadata `id`. Snapshot replacement
requires successful candidate provisioning. Keep payloads out of native
configuration, operator diagnostics, and test failure messages.

The `security-dynamodb` command reads secret values and passwords by bounded
standard input. Use the backend's strict JSON record decoder for secret input
before contacting DynamoDB. An operator provisioning the first record needs
Query to verify the empty record partition. API-key issuance has deliberate
one-time output.
Handle a broken stdout pipe as a write failure so the process can revoke the
committed key and report uncertainty if revocation cannot be confirmed.
The adapter provides the DynamoDB outbox. Run its SMTP worker through
`security-dynamodb`. It borrows the Go queue and closes before the queue.
Pass the command's signal context through setup and the Go worker's entire
lifetime so shutdown cannot start a detached delivery. The Go worker bounds
QUIT independently after the relay accepts DATA. Keep the ticket adapter's
implicit per-instance identity attachment and reject an explicit target. Refresh still uses private root state
for generation selection and requires a drained stop and restart when persistent
configuration changes.

File Vault declares `documents store NAME { driver dynamodb ... }` and selects
it with `documents api store NAME` under an enabled portal. Keep the module ID
`security.documents_stores.dynamodb` and native JSON `documents_stores` entry
stable. `PrepareDocumentsStore` freezes pure backend configuration. The core
portal owns the runtime handle opened by `NewDocumentsStore`. Keep AWS calls,
ciphertext and cleanup outside the companion. Verify adapted and native
configuration, the compiled module ID, and the browser-cookie TLS journey
against DynamoDB Local and the signed S3 fixture.

Hold the module pins in `go.mod`. For unreleased backend changes, use the
ignored workspace or xcaddy replacement in the [developer guide](../../../DEVELOPER.md).
Do not substitute an upstream fork or commit a local replace directive.
Run `make check-bundle` to verify every module ID and the operator command in
the compiled Caddy binary. CI and local `make ci-check` use this target.
