// Package managerweb embeds only the manager UI assets.
package managerweb

import "embed"

// Files contains the manager's static single-page application.
//
//go:embed index.html styles.css app.js
var Files embed.FS
