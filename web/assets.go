package web

import (
	"compress/gzip"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"golang.org/x/net/http/httpguts"
)

// Release builds store JS and CSS once, already compressed. Serve the
// original URLs, including for clients that do not negotiate gzip.
func serveAsset(files fs.FS) gin.HandlerFunc {
	root := http.FS(files)
	return func(c *gin.Context) {
		name := strings.TrimPrefix(c.Param("filepath"), "/")
		if !fs.ValidPath(name) || strings.HasSuffix(name, ".gz") {
			c.Status(http.StatusNotFound)
			return
		}
		f, err := root.Open(name + ".gz")
		packed := err == nil
		if !packed {
			f, err = root.Open(name)
		}
		if err != nil {
			c.Status(http.StatusNotFound)
			return
		}
		defer f.Close()
		if info, err := f.Stat(); err != nil || info.IsDir() {
			c.Status(http.StatusNotFound)
			return
		}
		c.Header("Cache-Control", "max-age=31536000")
		if packed {
			c.Header("Vary", "Accept-Encoding")
			c.Header("Content-Type", mime.TypeByExtension(path.Ext(name)))
			if !httpguts.HeaderValuesContainsToken(c.Request.Header.Values("Accept-Encoding"), "gzip") {
				reader, err := gzip.NewReader(f)
				if err != nil {
					c.Status(http.StatusInternalServerError)
					return
				}
				defer reader.Close()
				if c.Request.Method != http.MethodHead {
					_, _ = io.Copy(c.Writer, reader)
				}
				return
			}
			c.Header("Content-Encoding", "gzip")
		}
		http.ServeContent(c.Writer, c.Request, name, time.Time{}, f)
	}
}
