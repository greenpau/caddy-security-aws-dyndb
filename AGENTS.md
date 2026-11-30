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

The host guidance is pinned to Caddy Security v1.7.0, commit
`3225a2b426889e4e1abe5101ee6261a50af8b47f`. The shared AuthCrunch guidance
is pinned to v1.6.0, commit `65130696c48c1d1feeef5a5aa86e5933127c7cd1`.
Resolve upstream references at the named revision. Keep upstream repos
read-only. [USER_GUIDE.md](USER_GUIDE.md) owns the operator instructions.
Use [DEVELOPER.md](DEVELOPER.md) for local development, CI, and releases.
