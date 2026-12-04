package ui

import (
	"embed"
	"io/fs"
)

// dist holds the built dashboard. `make web` writes it; it is committed so
// that building GlassJail needs only Go.
//
//go:embed all:dist
var dist embed.FS

// Assets returns the built dashboard files.
func Assets() fs.FS {
	sub, err := fs.Sub(dist, "dist")
	if err != nil {
		return nil
	}
	return sub
}
