package api

import (
	"fmt"
	"testing"

	"mogate/internal/model"
)

func TestLoopbackBanGuard(t *testing.T) {
	f := setup(t)
	for i, addr := range []string{"127.0.0.1", "127.20.1.2", "::1", "0:0:0:0:0:0:0:1", "::ffff:127.0.0.1", "::FFFF:7f00:3"} {
		id := fmt.Sprintf("loopback-%d", i)
		f.s.Publish(model.AttackEvent{ID: id, ClientIP: addr})
		f.call("POST", "/events/"+id+"/ban-ip", `{"duration_seconds":300}`, 400)
		f.call("POST", "/rules/ip", fmt.Sprintf(`{"ip_cidr":%q,"list_type":"blacklist","duration_seconds":60}`, addr), 400)
	}
	for _, cidr := range []string{"127.0.0.0/8", "127.1.2.3/24", "127.2.3.4/32", "::1/128", "::ffff:127.0.0.0/104", "::ffff:7f00:1/128"} {
		f.call("POST", "/rules/ip", fmt.Sprintf(`{"ip_cidr":%q,"list_type":"blacklist","confirm_permanent":true}`, cidr), 400)
	}
	if rows, err := f.s.Store.IPRules(); err != nil || len(rows) != 0 {
		t.Fatal("refused rules were persisted", rows, err)
	}
	f.call("POST", "/rules/ip", `{"ip_cidr":"127.0.0.1","list_type":"whitelist"}`, 200)
	for _, cidr := range []string{"0.0.0.0/0", "::/0", "10.0.0.1", "::ffff:192.0.2.1", "::2", "1270::1"} {
		if err := validateNewIPRule(model.IPRule{IPCIDR: cidr, ListType: "blacklist"}); err != nil {
			t.Error(cidr, err)
		}
	}
}
