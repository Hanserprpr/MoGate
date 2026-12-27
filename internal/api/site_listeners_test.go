package api

import (
	"fmt"
	"slices"
	"testing"
)

func TestListenAddressPermissions(t *testing.T) {
	f := setup(t)
	payload := fmt.Sprintf(`{"name":"bound","listen_addresses":["127.0.0.1","::1"],"domains":["app.test"],"listen_port":%d,"enabled":false,"upstream":"https://origin.example.org"}`, freePort(t))
	site := f.call("POST", "/sites", payload, 200)
	id := site["id"].(string)
	f.call("POST", "/system/users", `{"username":"listenerops","password":"ops-password","role":"operator"}`, 200)
	f.token = f.call("POST", "/auth/login", `{"username":"listenerops","password":"ops-password"}`, 200)["token"].(string)
	f.call("POST", "/sites", payload, 403)
	f.call("PUT", "/sites/"+id, `{"name":"same binding"}`, 200)
	for _, addresses := range []string{`[]`, `["0.0.0.0"]`, `["127.0.0.2","::1"]`} {
		f.call("PUT", "/sites/"+id, `{"listen_addresses":`+addresses+`}`, 403)
	}
	saved, err := f.s.Store.Site(id)
	if err != nil || !slices.Equal(saved.ListenAddresses, []string{"127.0.0.1", "::1"}) {
		t.Fatal(saved.ListenAddresses, err)
	}
}
