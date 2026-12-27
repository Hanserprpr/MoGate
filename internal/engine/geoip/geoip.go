// Package geoip performs offline country lookups using the user-country
// dataset from sapics/ip-location-db (PDDL 1.0). See generate.go for updates.
// Snapshot 2026-12-26, 609400 IPv4/IPv6 ranges, source CSV SHA-256:
// 40c521a9fead1605afb5905f1a0bee16782bd807768a7754cc81e5faf507ac28.
package geoip

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"

	"golang.org/x/text/language"
	"golang.org/x/text/language/display"
	"mogate/internal/model"
)

// EmbeddedRangeCount reports the snapshot size without loading either table.
const EmbeddedRangeCount = 609400

//go:embed ipv4.gz
var v4Data []byte

//go:embed ipv6.gz
var v6Data []byte

// Each entry contains the first address (network byte order) and its
// two-byte country code. Gaps have their own ZZ entries. Fixed strides
// allow binary search without allocating a trie or a per-entry object.
var (
	v4Once, v6Once, namesOnce sync.Once
	v4, v6                    string
	names                     map[string]string
)

func loadV4() string {
	v4Once.Do(func() { v4 = unpack(v4Data, 6) })
	return v4
}

func loadV6() string {
	v6Once.Do(func() { v6 = unpack(v6Data, 18) })
	return v6
}

func loadNames() map[string]string {
	namesOnce.Do(func() { names = countryNames() })
	return names
}

func unpack(data []byte, stride int) string {
	z, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		panic(err)
	}
	defer z.Close()
	// Only built-in files are accepted. Pre-size from the gzip ISIZE field.
	var table strings.Builder
	table.Grow(int(binary.LittleEndian.Uint32(data[len(data)-4:])))
	if _, err = io.Copy(&table, z); err != nil {
		panic(err)
	}
	if table.Len() == 0 || table.Len()%stride != 0 {
		panic("invalid embedded GeoIP table")
	}
	return table.String()
}

// RangeCount excludes the ZZ gap markers and end sentinels from both tables.
func RangeCount() int {
	count := 0
	for stride, table := range map[int]string{6: loadV4(), 18: loadV6()} {
		for i := stride; i <= len(table); i += stride {
			if table[i-2:i] != "ZZ" {
				count++
			}
		}
	}
	return count
}

func countryNames() map[string]string {
	out := map[string]string{"ZZ": "未知", "LOCAL": "内网", "AN": "荷属安的列斯"}
	zh := display.SimplifiedChinese.Regions()
	for _, region := range language.Supported.Regions() {
		if region.IsCountry() && len(region.String()) == 2 {
			if name := zh.Name(region); name != "" {
				out[region.String()] = name
			}
		}
	}
	return out
}

func CountryName(code string) string {
	names := loadNames()
	if name, ok := names[code]; ok {
		return name
	}
	return names["ZZ"]
}

// Lookup returns the country code and a Simplified Chinese name. An IP
// allocation is an estimate of location, especially for anycast addresses.
func Lookup(ip string) (code, name string) {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return "ZZ", CountryName("ZZ")
	}
	addr = addr.Unmap()
	switch {
	case addr.IsUnspecified():
		return "ZZ", CountryName("ZZ")
	case addr.IsLoopback():
		return "LOCAL", "本地"
	case addr.IsPrivate(), addr.IsLinkLocalUnicast():
		return "LOCAL", "内网"
	}
	var table string
	if addr.Is4() {
		table = loadV4()
	} else {
		table = loadV6()
	}
	key := string(addr.AsSlice())
	stride := len(key) + 2
	end := stride * sort.Search(len(table)/stride, func(i int) bool {
		offset := i * stride
		return table[offset:offset+len(key)] > key
	})
	if end == 0 {
		return "ZZ", CountryName("ZZ")
	}
	code = table[end-2 : end]
	return code, CountryName(code)
}

func Validate(cfg model.GeoRuleConfig) error {
	if cfg.Mode != "blacklist" && cfg.Mode != "whitelist" && (cfg.Enabled || cfg.Mode != "") {
		return fmt.Errorf("invalid geo mode %q", cfg.Mode)
	}
	if cfg.Action != "block" && cfg.Action != "observe" && cfg.Action != "challenge" && (cfg.Enabled || cfg.Action != "") {
		return fmt.Errorf("invalid geo action %q", cfg.Action)
	}
	for _, code := range cfg.Countries {
		if _, ok := loadNames()[code]; !ok {
			return fmt.Errorf("invalid geo country %q", code)
		}
	}
	return nil
}

// Match reports whether the caller should apply the configured action.
// Private networks stay reachable under a whitelist. Administrators can
// explicitly blacklist LOCAL.
func Match(cfg model.GeoRuleConfig, code string) bool {
	if !cfg.Enabled {
		return false
	}
	listed := slices.Contains(cfg.Countries, code)
	if cfg.Mode == "whitelist" {
		return code != "LOCAL" && !listed
	}
	return listed
}
