//go:build webui

package webui

import (
	"embed"
	"io/fs"
)

// dist is copied from web/dist by the server image build. The tag keeps a
// plain `go build` working in a source checkout where the dashboard has not
// been compiled yet.
//
//go:embed all:dist
var dist embed.FS

func init() {
	sub, err := fs.Sub(dist, "dist")
	if err == nil {
		embedded = sub
	}
}
