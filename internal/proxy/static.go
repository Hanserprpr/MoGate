package proxy

import (
	"errors"
	"fmt"
	"html"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"net/url"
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

// For a directory, return only its metadata. Listing must be explicitly enabled.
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
	verification := r.verificationFile(t, uri)
	if verification {
		root = verificationRoot(root)
		if root == nil {
			http.NotFound(w, req)
			return
		}
		defer root.Close()
		uri = strings.TrimPrefix(uri, "/.well-known")
	}
	if t.Alias {
		uri = strings.TrimPrefix(uri, t.Path)
	}
	name := strings.Trim(uri, "/")
	home := name == ""
	var f *os.File
	var info fs.FileInfo
	if !home {
		f, info, err = openAsset(root, name)
	}
	if verification && f == nil {
		http.NotFound(w, req)
		return
	}
	if home || err == nil && info.IsDir() {
		if !home && !strings.HasSuffix(req.URL.Path, "/") {
			http.Redirect(w, req, withTrailingSlash(req.URL), http.StatusMovedPermanently)
			return
		}
		dir := name
		for _, index := range t.indexFiles() {
			name = path.Join(dir, index)
			f, info, err = openAsset(root, name)
			if f != nil || !errors.Is(err, fs.ErrNotExist) && err != nil {
				break
			}
		}
		if f == nil && t.AutoIndex && (err == nil || errors.Is(err, fs.ErrNotExist)) {
			serveDirectory(w, req, root, dir)
			return
		}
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
	if isScript(name) {
		http.NotFound(w, req)
		return
	}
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
	if t.CacheSeconds > 0 && !slices.Contains(t.indexFiles(), path.Base(name)) {
		h.Set("Cache-Control", fmt.Sprintf("max-age=%d", t.CacheSeconds))
	}
	if r.site.AuthGate.Enabled {
		h.Set("Cache-Control", "private, no-cache")
	}
	state, _ := req.Context().Value(requestKey{}).(*requestState)
	if inspect && dlpMediaType(contentType) || state != nil && (state.presence || state.prompt) && browserHTML(h,"") {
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

// Never fall back to downloading a PHP source file when a gateway or a
// location is missing. Check the original name of compressed variants too.
func isScript(name string) bool {
	for _, part := range strings.Split(strings.ToLower(path.Base(name)), ".")[1:] {
		if strings.HasPrefix(part, "php") || part == "phtml" || part == "phar" || part == "inc" {
			return true
		}
	}
	return false
}

func (t *pathTarget) indexFiles() []string {
	return append([]string{t.Index}, t.Indexes...)
}

// tryFile may select another content handler, for example an index.php
// front controller. All lookups stay inside the same checked document root.
func (r *route) tryFile(s *requestState, t *pathTarget) string {
	root, err := staticRoot(t.Root, r.dataDir)
	if err != nil {
		return "=404"
	}
	defer root.Close()
	uri := s.effective.Path
	if t.Alias {
		uri = strings.TrimPrefix(uri, t.Path)
	}
	name := strings.Trim(uri, "/")
	if n := len(t.TryFiles); n != 0 {
		found := false
		for _, item := range t.TryFiles[:n-1] {
			wantDir := strings.HasSuffix(item, "/")
			candidate := strings.Trim(strings.Replace(item, "$uri", uri, 1), "/")
			if candidate == "" {
				if !wantDir {
					continue
				}
			} else {
				info, err := staticInfo(root, candidate)
				if err != nil || info.IsDir() != wantDir {
					continue
				}
			}
			found = true
			name = candidate
			u := *s.effective
			u.Path = "/" + candidate
			if t.Alias {
				u.Path = strings.TrimRight(t.Path, "/") + u.Path
			}
			// A trailing slash in a try_files expression tests for a
			// directory. Preserve the request's original slash so the
			// static handler can redirect before serving its index.
			if wantDir && strings.HasSuffix(uri, "/") && !strings.HasSuffix(u.Path, "/") {
				u.Path += "/"
			}
			u.RawPath = ""
			s.setEffective(&u)
			break
		}
		if !found {
			return t.TryFiles[n-1]
		}
	}
	if strings.HasSuffix(s.effective.Path, "/") {
		for _, index := range t.indexFiles() {
			if info, err := staticInfo(root, path.Join(name, index)); err == nil && info.Mode().IsRegular() {
				if isScript(index) {
					return path.Join(s.effective.Path, index)
				}
				break
			}
		}
	}
	return ""
}

func serveDirectory(w http.ResponseWriter, req *http.Request, root *os.Root, dir string) {
	if dir == "" {
		dir = "."
	}
	file, err := root.Open(dir)
	if err != nil {
		http.NotFound(w, req)
		return
	}
	defer file.Close()
	entries, err := file.ReadDir(2001)
	if err != nil && !errors.Is(err, io.EOF) {
		http.NotFound(w, req)
		return
	}
	if len(entries) > 2000 {
		http.Error(w, "Too many entries", 403)
		return
	}
	slices.SortFunc(entries, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	var b strings.Builder
	title := html.EscapeString(req.URL.Path)
	fmt.Fprintf(&b, `<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>%s</title><h1>%s</h1><ul>`, title, title)
	for _, item := range entries {
		name := item.Name()
		if isScript(name) || strings.ContainsAny(name, "\\\n\r") {
			continue
		}
		info, err := staticInfo(root, path.Join(dir, name))
		if err != nil {
			continue
		}
		href := "./" + url.PathEscape(name)
		if info.IsDir() {
			href += "/"
			name += "/"
		}
		fmt.Fprintf(&b, `<li><a href="%s">%s</a></li>`, html.EscapeString(href), html.EscapeString(name))
	}
	b.WriteString("</ul></html>")
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "private, no-store")
	h.Set("Content-Length", fmt.Sprint(b.Len()))
	w.WriteHeader(200)
	if req.Method != "HEAD" {
		_, _ = io.WriteString(w, b.String())
	}
}
