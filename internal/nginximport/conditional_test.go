package nginximport

import "testing"

func TestConditionalRejectsPartialConversions(t *testing.T) {
	for _, body := range []string{
		`set missing_dollar value;`,
		`set $name value extra;`,
		`if ($uri ~ "^/a.*(?!private)") { return 302 /new; }`,
		`if ($uri ~ "^/a(?!private)(remaining)") { return 302 /new; }`,
		`if ($uri ~ "^/a(?=b)") { return 302 /new; }`,
		`if ($uri = "/a") { set $flag 1; proxy_pass http://other; }`,
		`if ($uri = "/a") { return 302 /new; set $flag 1; }`,
		`if ($uri = "/a") { if ($host = "example.org") { return 302 /new; } }`,
	} {
		c := parseSite(t, "server {server_name app.test; "+body+" location / { return 404; }}")
		if c.Supported || c.Recommended {
			t.Errorf("unexpected partial conversion: %s", body)
		}
	}
	if c := parseSite(t, "server {server_name app.test; set $a 1;}"); c.Supported || c.Recommended {
		t.Error("a bare set directive must not become a site target")
	}
}

func TestConditionalClonesAndOrder(t *testing.T) {
	c := parseSite(t, `server {server_name app.test;
		set $flag 1;
		if ( $flag ) { set $a 1; set $b "$a/$flag"; return 301 https://new.example/$b; }
		location / {return 404;}
	}`)
	if !c.Recommended || len(c.Site.Web.Rewrites) != 2 {
		t.Fatal(c.Warnings)
	}
	web := c.Site.Web.Clone()
	step := web.Rewrites[1]
	if len(step.Set) != 2 || step.Set[0].Name != "a" || step.Set[1].Value != "$a/$flag" || !step.NginxReturn || step.Code != 301 {
		t.Fatal(step)
	}
	step.Set[0].Value = "changed"
	if c.Site.Web.Rewrites[1].Set[0].Value != "1" {
		t.Fatal("mutable set list shared after clone")
	}
}
