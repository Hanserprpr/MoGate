package proxy

import (
	"net/http/httptest"
	"testing"
)

func TestSelfTestTokenBoundToOneLocalProbe(t *testing.T) {
	m := &Manager{}
	for _, tc := range []struct {
		site, ip, peer string
		valid          bool
	}{
		{"site", "127.0.0.1", "127.0.0.1:50", true},
		{"site", "::1", "[::1]:50", true},
		{"site", "192.0.2.1", "127.0.0.1:50", false},
		{"site", "127.0.0.1", "192.0.2.1:50", false},
		{"other", "127.0.0.1", "127.0.0.1:50", false},
	} {
		r := httptest.NewRequest("GET", "http://app.test/__mogate_selftest__?a=1", nil)
		r.RemoteAddr = tc.peer
		done := m.MarkSelfTest(r, "site", "scanner")
		token := r.Header.Get(selfTestHeader)
		if ok, err := m.consumeSelfTest(tc.site, r, tc.ip); ok != tc.valid || (err == nil) != tc.valid || r.Header.Get(selfTestHeader) != "scanner" {
			t.Fatal(tc, ok, err)
		}
		r.Header.Set(selfTestHeader, token)
		if ok, _ := m.consumeSelfTest(tc.site, r, tc.ip); ok {
			t.Fatal("replayed probe")
		}
		done()
	}
}
