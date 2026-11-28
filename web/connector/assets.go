// Package connectorweb embeds only the connector's minimal UI assets.
package connectorweb

import "embed"

// Files contains the connector's static single-page application.
//
//go:embed index.html styles.css app.js
var Files embed.FS
