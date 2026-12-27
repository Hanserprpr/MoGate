package geoip

import (
	"os"
	"os/exec"
	"sync"
	"testing"

	"mogate/internal/model"
)

func TestLookup(t *testing.T) {
	for _, tc := range []struct{ ip, code, name string }{
		{"127.0.0.1", "LOCAL", "本地"}, {"::1", "LOCAL", "本地"},
		{"10.0.0.2", "LOCAL", "内网"}, {"192.168.0.1", "LOCAL", "内网"}, {"172.31.255.255", "LOCAL", "内网"}, {"fd01::1", "LOCAL", "内网"},
		{"1.1.1.1", "AU", "澳大利亚"}, {"8.8.8.8", "US", "美国"}, {"::ffff:8.8.8.8", "US", "美国"},
		{"114.114.114.114", "CN", "中国"}, {"223.5.5.5", "CN", "中国"}, {"202.12.27.33", "JP", "日本"},
		{"2001:4860:4860::8888", "US", "美国"}, {"2400:3200::1", "CN", "中国"},
		{"193.0.6.139", "NL", "荷兰"}, {"196.216.2.1", "ZA", "南非"}, {"200.160.2.3", "BR", "巴西"},
		{"1.1.0.255", "CN", "中国"}, {"1.1.1.0", "AU", "澳大利亚"}, {"1.1.1.255", "AU", "澳大利亚"}, {"1.1.2.0", "CN", "中国"},
		{"0.0.0.0", "ZZ", "未知"}, {"192.0.2.1", "ZZ", "未知"}, {"2001:db8::1", "ZZ", "未知"}, {"bad", "ZZ", "未知"},
	} {
		if code, name := Lookup(tc.ip); code != tc.code || name != tc.name {
			t.Errorf("%s: got %s/%s, want %s/%s", tc.ip, code, name, tc.code, tc.name)
		}
	}
}

func TestTableIntegrity(t *testing.T) {
	if got := RangeCount(); got != EmbeddedRangeCount {
		t.Fatalf("RangeCount() = %d, want EmbeddedRangeCount = %d", got, EmbeddedRangeCount)
	}
	for stride, table := range map[int]string{6: loadV4(), 18: loadV6()} {
		seen := map[string]bool{}
		for i := 0; i < len(table); i += stride {
			if i > 0 && table[i:i+stride-2] <= table[i-stride:i-2] {
				t.Fatalf("unsorted address at %d", i)
			}
			seen[table[i+stride-2:i+stride]] = true
		}
		if len(seen) < 200 {
			t.Fatalf("only %d countries", len(seen))
		}
		for code := range seen {
			if loadNames()[code] == "" {
				t.Errorf("country name missing for %q", code)
			}
		}
	}
}

func TestGeoRule(t *testing.T) {
	cfg := model.GeoRuleConfig{Enabled: true, Mode: "blacklist", Countries: []string{"CN", "AU"}, Action: "challenge"}
	if err := Validate(cfg); err != nil {
		t.Fatal(err)
	}
	if !Match(cfg, "CN") || Match(cfg, "US") || Match(cfg, "LOCAL") {
		t.Fatal("blacklist mismatch")
	}
	cfg.Mode = "whitelist"
	if Match(cfg, "CN") || !Match(cfg, "US") || Match(cfg, "LOCAL") || !Match(cfg, "ZZ") {
		t.Fatal("whitelist mismatch")
	}
	cfg.Mode = "blacklist"
	cfg.Countries = []string{"LOCAL"}
	if !Match(cfg, "LOCAL") {
		t.Fatal("explicit LOCAL blacklist ignored")
	}
	cfg.Enabled = false
	if Match(cfg, "LOCAL") {
		t.Fatal("disabled rule matched")
	}
	for _, invalid := range []model.GeoRuleConfig{
		{Mode: "graylist"}, {Action: "allow"}, {Countries: []string{"AAA"}}, {Countries: []string{"XX"}}, {Enabled: true},
	} {
		if Validate(invalid) == nil {
			t.Errorf("accepted %+v", invalid)
		}
	}
}

func BenchmarkLookup(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		Lookup("2001:4860:4860::8888")
	}
}

func TestLazyConcurrentLookup(t *testing.T) {
	// Use a fresh process even with -shuffle or repeated test runs.
	if os.Getenv("MOGATE_GEOIP_COLD_TEST") != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestLazyConcurrentLookup$")
		cmd.Env = append(os.Environ(), "MOGATE_GEOIP_COLD_TEST=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return
	}
	var wg sync.WaitGroup
	check := func(ip, code, name string) {
		for range 16 {
			wg.Go(func() {
				if c, n := Lookup(ip); c != code || n != name {
					t.Errorf("%s: %s/%s", ip, c, n)
				}
			})
		}
	}
	check("::ffff:127.0.0.1", "LOCAL", "本地")
	check("::1", "LOCAL", "本地")
	check("10.0.0.2", "LOCAL", "内网")
	check("fe80::2", "LOCAL", "内网")
	check("169.254.1.2", "LOCAL", "内网")
	wg.Wait()
	if v4 != "" || v6 != "" {
		t.Fatal("local lookups loaded GeoIP tables")
	}
	check("::ffff:8.8.8.8", "US", "美国")
	wg.Wait()
	if v4 == "" || v6 != "" {
		t.Fatal("IPv4 should load only its own table")
	}
	check("2001:4860:4860::8888", "US", "美国")
	wg.Go(func() {
		if RangeCount() != EmbeddedRangeCount {
			t.Error("unexpected range count")
		}
	})
	wg.Wait()
}
