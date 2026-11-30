// The Caddy fixture includes the upstream host and this companion bundle.
package main

import (
	caddycmd "github.com/caddyserver/caddy/v2/cmd"
	_ "github.com/caddyserver/caddy/v2/modules/standard"
	_ "github.com/greenpau/caddy-security"
	_ "github.com/greenpau/caddy-security-aws-dyndb"
)

func main() { caddycmd.Main() }
