# Repository Guidelines

This module adapts the AuthCrunch DynamoDB backends to stock Caddy Security.
The companion owns module registration, Caddyfile adaptation, runtime
handoff, and administrative commands. Storage state and AWS calls belong to
the Go backend module.

Use [skill-authoring](.codex/skills/skill-authoring/SKILL.md) to create, route, or validate repository skills.
Use [source-code-management](.codex/skills/source-code-management/SKILL.md) to write or review commit messages.
Use [plugin-development](.codex/skills/plugin-development/SKILL.md) to select a public host contract and maintain a DynamoDB companion.
Use [coding-directives](.codex/skills/coding-directives/SKILL.md) to maintain Go API ownership, parser integration, and runtime lifecycle.
Use [release-and-versioning](.codex/skills/release-and-versioning/SKILL.md) to validate module versions and coordinate a requested release.
Use [testing-and-ci](.codex/skills/testing-and-ci/SKILL.md) to validate changes locally and in CI.

The host guidance is pinned to Caddy Security v1.8.1, commit
`053009de7fe44a135ce2cc6e963434cdcf416e55`. The shared AuthCrunch guidance
is pinned to v1.7.1, commit `b458c95cc4a7f5d10228755b906ee0ae630b76a0`.
Resolve upstream references at the named revision. Upstream changes require
an explicitly coordinated integration contract, such as the File Vault factory.
[USER_GUIDE.md](USER_GUIDE.md) owns the operator instructions.
Use [DEVELOPER.md](DEVELOPER.md) for local development, CI, and releases.
