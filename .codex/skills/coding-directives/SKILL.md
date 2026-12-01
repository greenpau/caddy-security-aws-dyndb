---
name: coding-directives
description: Maintain companion Go interfaces, Caddyfile and native configuration, runtime ownership and diagnostic redaction.
---

# Coding Directives

Follow the [Caddy Security coding contracts](https://github.com/greenpau/caddy-security/blob/053009de7fe44a135ce2cc6e963434cdcf416e55/.codex/skills/coding-directives/SKILL.md)
for public host extension work. Use [configuration parsers](references/configuration-parsers.md)
for local tokenization and validation boundaries.

## Repository scope

Write to this companion checkout for host work. Keep the backend's public APIs
authoritative for store operations. Read upstream source at the selected
versions. Preserve Go interface capabilities and provide compile-time guards.
Keep operator diagnostics free of configuration secret fields, SMTP credentials,
or backend payloads. HTTP authentication and authorization decisions remain in
the existing Caddy and AuthCrunch consumers.
