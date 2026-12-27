package proxy

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"mogate/internal/model"
)

func phpSite(t *testing.T, root, address string) model.Site {
	s := siteFor(t, "")
	s.Routes = []model.PathRoute{
		{Path: "/", Root: root, Index: "index.php", Indexes: []string{"index.html"}, TryFiles: []string{"$uri", "$uri/", "/index.php?$args"}},
		{Path: `\.php$`, Regex: true, App: &model.AppGateway{Protocol: "fastcgi", Address: address, Root: root}},
	}
	return s
}

// Integration fixture and command are in scripts/test-php-fpm.sh. The fast
// protocol tests below run without any external services.
func TestPHPFPMIntegration(t *testing.T) {
	root, address := os.Getenv("MOGATE_TEST_FPM_ROOT"), os.Getenv("MOGATE_TEST_FPM_ADDRESS")
	if root == "" || address == "" {
		t.Skip("use scripts/test-php-fpm.sh")
	}
	m, _ := setup(t)
	m.bindHost = "127.0.0.1"
	s := phpSite(t, root, address)
	load(t, m, s)
	for _, uri := range []string{"/index.php?q=one", "/articles/42?q=one", "/?q=one"} {
		resp, body := request(t, http.DefaultClient, s, s.Domains[0], uri, "payload")
		if resp.StatusCode != 201 || resp.Header.Get("X-App-Test") != "php-fpm" ||
			body != "POST|"+uri+"|/index.php|one|payload" {
			t.Fatalf("%s => %d %v %q", uri, resp.StatusCode, resp.Header, body)
		}
	}
	if _, body := fetchPath(t, s, "GET", "/asset.txt", 200); body != "static" {
		t.Fatal(body)
	}
	fetchPath(t, s, "GET", "/absent.php", 404)
}

func TestAppProtocols(t *testing.T) {
	for _, protocol := range []string{"fastcgi", "uwsgi", "scgi"} {
		t.Run(protocol, func(t *testing.T) {
			m, _ := setup(t)
			root := t.TempDir()
			asset(t, root, "index.php", "<?php /* never send to a visitor */")
			network, addr := "tcp", "127.0.0.1:0"
			if protocol == "scgi" {
				network = "unix"
				addr = filepath.Join(root, "app.sock")
				if len(addr) > 100 {
					t.Skip("test root too long for unix socket")
				}
			}
			ln, err := net.Listen(network, addr)
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			result := make(chan error, 1)
			go func() {
				conn, err := ln.Accept()
				if err != nil {
					result <- err
					return
				}
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(5 * time.Second))
				result <- appMock(conn, protocol)
			}()
			address := ln.Addr().String()
			if network == "unix" {
				address = "unix:" + address
			}
			s := phpSite(t, root, address)
			if protocol != "fastcgi" {
				s.Routes = []model.PathRoute{{Path: "/", App: &model.AppGateway{Protocol: protocol, Address: address}}}
			}
			s.Web = &model.WebConfig{HTTPPolicy: model.HTTPPolicy{
				Proxy:          model.ProxyOptions{Buffering: "on", BufferKB: 1},
				RequestHeaders: []model.HeaderRule{{Name: "Host", Value: "backend.test"}, {Name: "User-Agent", Op: "remove"}},
			}}
			load(t, m, s)
			resp, body := request(t, http.DefaultClient, s, "app.local", "/orders?q=42", "test-body")
			if err := <-result; err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != 201 || body != "hello" || resp.Header.Get("X-Backend") != "yes" {
				t.Fatal(resp.StatusCode, body, resp.Header)
			}
			if protocol == "fastcgi" {
				fetchPath(t, s, "GET", "/missing.php", 404)
				s.Routes = s.Routes[:1]
				load(t, m, s)
				fetchPath(t, s, "GET", "/index.php", 404)
			}
		})
	}
}

func appMock(conn net.Conn, protocol string) error {
	br := bufio.NewReader(conn)
	var params, body []byte
	switch protocol {
	case "fastcgi":
		for {
			var h [8]byte
			if _, err := io.ReadFull(br, h[:]); err != nil {
				return err
			}
			size := binary.BigEndian.Uint16(h[4:])
			data := make([]byte, size)
			if _, err := io.ReadFull(br, data); err != nil {
				return err
			}
			if h[1] == 4 {
				params = append(params, data...)
			}
			if h[1] == 5 {
				if size == 0 {
					break
				}
				body = append(body, data...)
			}
		}
	case "scgi", "uwsgi":
		var length int
		if protocol == "scgi" {
			raw, err := br.ReadString(':')
			if err != nil {
				return err
			}
			length, err = strconv.Atoi(strings.TrimSuffix(raw, ":"))
			if err != nil {
				return err
			}
		} else {
			var h [4]byte
			if _, err := io.ReadFull(br, h[:]); err != nil {
				return err
			}
			if h[0] != 0 || h[3] != 0 {
				return fmt.Errorf("unexpected uwsgi modifier")
			}
			length = int(binary.LittleEndian.Uint16(h[1:]))
		}
		params = make([]byte, length)
		if _, err := io.ReadFull(br, params); err != nil {
			return err
		}
		if protocol == "scgi" {
			if b, _ := br.ReadByte(); b != ',' || !bytes.HasPrefix(params, []byte("CONTENT_LENGTH\x009\x00SCGI\x001\x00")) {
				return fmt.Errorf("incorrect SCGI framing")
			}
		}
		if protocol == "uwsgi" && !bytes.Contains(params, []byte("\x0e\x00REQUEST_METHOD\x04\x00POST")) {
			return fmt.Errorf("incorrect uwsgi vars")
		}
		body = make([]byte, 9)
		if _, err := io.ReadFull(br, body); err != nil {
			return err
		}
	}
	if !bytes.Contains(params, []byte("/orders?q=42")) || !bytes.Contains(params, []byte("POST")) || string(body) != "test-body" {
		return fmt.Errorf("incorrect parameters or request body")
	}
	if !bytes.Contains(params, []byte("backend.test")) || bytes.Contains(params, []byte("HTTP_USER_AGENT")) {
		return fmt.Errorf("application gateway did not apply host override and user-agent removal")
	}
	headers := "X-Backend: yes\r\nContent-Type: text/plain\r\n\r\nhello"
	switch protocol {
	case "fastcgi":
		if !bytes.Contains(params, []byte("SCRIPT_FILENAME")) || !bytes.Contains(params, []byte("index.php")) {
			return fmt.Errorf("missing php script")
		}
		if err := writeFCGI(conn, 7, []byte("not for user")); err != nil {
			return err
		}
		for _, chunk := range []string{"Status: 201 Created\r", "\n" + headers, ""} {
			if err := writeFCGI(conn, 6, []byte(chunk)); err != nil {
				return err
			}
		}
		return writeFCGI(conn, 3, make([]byte, 8))
	case "uwsgi":
		_, err := io.WriteString(conn, "HTTP/1.1 201 Created\r\n"+headers)
		return err
	default:
		_, err := io.WriteString(conn, "Status: 201 Created\r\n"+headers)
		return err
	}
}

func TestWebStaticEnhancements(t *testing.T) {
	m, _ := setup(t)
	root := t.TempDir()
	asset(t, root, "index.htm", "second")
	asset(t, root, "page.html", "page")
	asset(t, root, "files/public.txt", "hello")
	asset(t, root, "files/.hidden", "private")
	asset(t, root, "files/app.php", "private")
	asset(t, root, "files/<hello>.txt", "escape")
	s := siteFor(t, "")
	s.Routes = []model.PathRoute{
		{Path: "/", Root: root, Indexes: []string{"index.htm"}, TryFiles: []string{"$uri", "$uri/", "$uri.html", "@missing"}},
		{Path: "/files/", Root: root, AutoIndex: true},
		{Path: "@missing", Redirect: &model.Redirect{Location: "/fallback", Code: 302}},
	}
	load(t, m, s)
	for uri, want := range map[string]string{"/": "second", "/page": "page", "/files/public.txt": "hello"} {
		if _, got := fetchPath(t, s, "GET", uri, 200); got != want {
			t.Fatal(uri, got)
		}
	}
	if h, _ := fetchPath(t, s, "GET", "/files?q=a%2Bb", 301); h.Get("Location") != "/files/?q=a%2Bb" {
		t.Fatal("directory try_files should redirect before serving its contents", h)
	}
	_, body := fetchPath(t, s, "GET", "/files/", 200)
	if strings.Contains(body, "hidden") || strings.Contains(body, "php") || !strings.Contains(body, "public.txt") || !strings.Contains(body, "&lt;hello&gt;") {
		t.Fatal(body)
	}
	fetchPath(t, s, "GET", "/files/app.php", 404)
	fetchPath(t, s, "GET", "/missing", 302)
}

func TestWSGIIntegration(t *testing.T) {
	for _, proto := range []string{"uwsgi", "scgi"} {
		t.Run(proto, func(t *testing.T) {
			addr := os.Getenv("MOGATE_TEST_" + strings.ToUpper(proto) + "_ADDRESS")
			if addr == "" {
				t.Skip("use scripts/test-uwsgi.sh")
			}
			m, _ := setup(t)
			m.bindHost = "127.0.0.1"
			s := siteFor(t, "")
			s.Routes = []model.PathRoute{{Path: "/", App: &model.AppGateway{Protocol: proto, Address: addr},
				Policy: &model.HTTPPolicy{RequestHeaders: []model.HeaderRule{{Name: "X-App-Test", Value: proto}}}}}
			load(t, m, s)
			for _, size := range []int{8, 128 << 10} {
				payload := strings.Repeat("x", size)
				resp, body := request(t, http.DefaultClient, s, "app.local", "/orders?q=42", payload)
				if resp.StatusCode != 201 || resp.Header.Get("X-Backend") != "uwsgi" || body != "POST|/orders|q=42|"+proto+"|"+payload {
					t.Fatalf("%s: status=%d headers=%v bytes=%d sample=%q", proto, resp.StatusCode, resp.Header, len(body), clip(body, 80))
				}
			}
		})
	}
}
