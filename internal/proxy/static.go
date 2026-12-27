package proxy

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// Resolve the configured directory on each request so atomic releases can
// swap a symlink without a reload. Never mount the control-plane state tree.
func staticRoot(dir, dataDir string) (*os.Root, error) {
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, err
	}
	if filepath.Dir(resolved) == resolved || strings.Contains(filepath.ToSlash(resolved), "/.") {
		return nil, fs.ErrPermission
	}
	if dataDir != "" {
		data, err := filepath.Abs(dataDir)
		if err != nil {
			return nil, err
		}
		if real, err := filepath.EvalSymlinks(data); err == nil {
			data = real
		}
		sep := string(os.PathSeparator)
		if strings.HasPrefix(data+sep, resolved+sep) || strings.HasPrefix(resolved+sep, data+sep) {
			return nil, fs.ErrPermission
		}
	}
	return os.OpenRoot(resolved)
}

// os.Root confines lookups even if a directory changes during a request.
// Refuse hidden components, symlinks and special files before opening.
func staticInfo(root *os.Root, name string) (fs.FileInfo, error) {
	if len(name) > 4096 || !fs.ValidPath(name) || name == "." || strings.Contains("/"+name, "/.") {
		return nil, fs.ErrPermission
	}
	for i := range name {
		if name[i] == '/' {
			info, err := root.Lstat(name[:i])
			if err != nil {
				return nil, err
			}
			if !info.IsDir() {
				return nil, fs.ErrPermission
			}
		}
	}
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() && !info.IsDir() {
		return nil, fs.ErrPermission
	}
	return info, nil
}

// For a directory, return only its metadata. Callers must explicitly
// resolve an index file and never pass a directory to a listing handler.
func openAsset(root *os.Root, name string) (*os.File, fs.FileInfo, error) {
	info, err := staticInfo(root, name)
	if err != nil {
		return nil, nil, err
	}
	if info.IsDir() {
		return nil, info, nil
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, nil, err
	}
	current, err := f.Stat()
	if err != nil || !os.SameFile(info, current) || !current.Mode().IsRegular() {
		f.Close()
		return nil, nil, fs.ErrPermission
	}
	return f, current, nil
}

func (r *route) serveStatic(w http.ResponseWriter, req *http.Request, t *pathTarget) {
	h := w.Header()
	applySecurityHeaders(&http.Response{Header: h, Request: req}, r.site)
	if req.Method != http.MethodGet && req.Method != http.MethodHead {
		h.Set("Allow", "GET, HEAD")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	root, err := staticRoot(t.Root, r.dataDir)
	if err != nil {
		http.NotFound(w, req)
		return
	}
	defer root.Close()
	uri := req.URL.Path
	if t.Alias {
		uri = strings.TrimPrefix(uri, t.Path)
	}
	name := strings.Trim(uri, "/")
	home := name == ""
	if home {
		name = t.Index
	}
	f, info, err := openAsset(root, name)
	if err == nil && info.IsDir() {
		if !strings.HasSuffix(req.URL.Path, "/") {
			dest := *req.URL
			dest.Path += "/"
			dest.RawPath, dest.Scheme, dest.Host = "", "", ""
			http.Redirect(w, req, dest.RequestURI(), http.StatusMovedPermanently)
			return
		}
		name += "/" + t.Index
		f, info, err = openAsset(root, name)
	} else if f != nil && !home && strings.HasSuffix(uri, "/") {
		f.Close()
		http.NotFound(w, req)
		return
	}
	if errors.Is(err, fs.ErrNotExist) && t.SPA && path.Ext(strings.TrimSuffix(uri, "/")) == "" {
		name = t.Index
		f, info, err = openAsset(root, name)
	}
	if err != nil || f == nil {
		http.NotFound(w, req)
		return
	}
	defer f.Close()
	inspect := r.site.Mode != "bypass" && (r.site.DLP.Enabled || r.site.DynamicEncrypt.Enabled)
	// A build's encoded sidecar must not expose an unchecked copy of
	// a protected document when accessed by its literal filename.
	if inspect && (strings.HasSuffix(name, ".br") || strings.HasSuffix(name, ".gz")) {
		original := strings.TrimSuffix(name, path.Ext(name))
		if dlpMediaType(mime.TypeByExtension(path.Ext(original))) {
			if source, err := staticInfo(root, original); err == nil && source.Mode().IsRegular() {
				http.NotFound(w, req)
				return
			}
		}
	}
	contentType := mime.TypeByExtension(path.Ext(name))
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	h.Set("Content-Type", contentType)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-cache")
	if t.CacheSeconds > 0 && name != t.Index && !strings.HasSuffix(name, "/"+t.Index) {
		h.Set("Cache-Control", fmt.Sprintf("max-age=%d", t.CacheSeconds))
	}
	if r.site.AuthGate.Enabled {
		h.Set("Cache-Control", "private, no-cache")
	}
	if inspect && dlpMediaType(contentType) {
		r.serveInspected(w, req, f, info.Size())
		return
	}

	// Use precompressed build artifacts only when the original exists and
	// the variant is current. Ranges always address the identity bytes.
	h.Add("Vary", "Accept-Encoding")
	encoding := "identity"
	if req.Header.Get("Range") == "" {
		if variant, stat, enc := precompressed(root, name, info, req.Header); variant != nil {
			defer variant.Close()
			f, info, encoding = variant, stat, enc
			h.Set("Content-Encoding", enc)
			h.Set("Content-Length", fmt.Sprint(stat.Size()))
		}
	}
	h.Set("ETag", fmt.Sprintf(`"%x-%x-%s"`, info.ModTime().UnixNano(), info.Size(), encoding))
	http.ServeContent(w, req, name, info.ModTime(), f)
}

func precompressed(root *os.Root, name string, original fs.FileInfo, h http.Header) (*os.File, fs.FileInfo, string) {
	// The client's first choice may be missing from this build.
	choices := []string{"br", "gzip"}
	for len(choices) > 0 {
		enc := preferredEncoding(h, choices...)
		if enc == "identity" {
			break
		}
		suffix := ".br"
		if enc == "gzip" {
			suffix = ".gz"
		}
		if f, info, _ := openAsset(root, name+suffix); f != nil {
			if !info.ModTime().Before(original.ModTime()) {
				return f, info, enc
			}
			f.Close()
		}
		i := slices.Index(choices, enc)
		choices = slices.Delete(choices, i, i+1)
	}
	return nil, nil, ""
}

// Inspect the entire representation before serving any bytes. Reuse the
// proxy's bounded replay body so a file isn't re-read after inspection.
func (r *route) serveInspected(w http.ResponseWriter, req *http.Request, f *os.File, size int64) {
	resp := &http.Response{StatusCode: http.StatusOK, Header: w.Header().Clone(), Request: req, ContentLength: size, Body: f}
	resp.Header.Set("Cache-Control", "private, no-store")
	if err := r.inspectResponse(resp); err != nil {
		http.Error(w, "Response processing failed", http.StatusInternalServerError)
		return
	}
	defer resp.Body.Close()
	for k := range w.Header() {
		w.Header().Del(k)
	}
	for k, values := range resp.Header {
		w.Header()[k] = values
	}
	w.Header().Set("Content-Length", fmt.Sprint(resp.ContentLength))
	w.WriteHeader(resp.StatusCode)
	if req.Method != http.MethodHead {
		if _, err := io.CopyN(w, resp.Body, resp.ContentLength); err != nil {
			panic(http.ErrAbortHandler)
		}
	}
}
