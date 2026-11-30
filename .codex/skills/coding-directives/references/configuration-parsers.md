# Configuration Parsers

Delegate each complete backend block to its public Go parser. Preserve tokens
using AuthCrunch's encoded statement format. Reject malformed block boundaries,
extra header arguments, empty tokens, duplicate settings and unsupported
directives. Do not open storage during Caddyfile adaptation.

Native and Caddyfile configuration use the same normalized backend Config.
Use pure metadata and factories where the host exposes those interfaces.
Require a public host binding for each setting. Keep advanced category values
out of app generic maps and transport secrets out of Caddy JSON.
