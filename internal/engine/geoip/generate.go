//go:build ignore

// Convert the sapics/ip-location-db user-country dataset (PDDL 1.0) into
// sorted, fixed-size change points. This tool is only used to refresh data.
// https://github.com/sapics/ip-location-db/tree/main/user-country
// https://opendatacommons.org/licenses/pddl/1-0/
//
// From this directory, download user-country.csv and user-country.csv.sha256
// from https://github.com/sapics/ip-location-db/releases/download/{latest,checksum}/
// respectively, verify with shasum -a 256 -c user-country.csv.sha256, then run
// go run generate.go < user-country.csv. Builds and tests never need network access.
package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/csv"
	"fmt"
	"io"
	"log"
	"net/netip"
	"os"
)

type table struct {
	last  netip.Addr
	rows  bytes.Buffer
	count int
}

func (t *table) add(ip netip.Addr, country string) {
	t.rows.Write(ip.AsSlice())
	t.rows.WriteString(country)
	t.count++
}

func (t *table) save(file string) {
	if t.count < 100000 {
		log.Fatal("incomplete input")
	}
	t.add(t.last.Next(), "ZZ")
	var buf bytes.Buffer
	z, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	check(err)
	_, err = z.Write(t.rows.Bytes())
	check(err)
	check(z.Close())
	check(os.WriteFile(file, buf.Bytes(), 0644))
	fmt.Printf("%s: %d change points, %d bytes (%d gzipped)\n", file, t.count, t.rows.Len(), buf.Len())
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func main() {
	var v4, v6 table
	hash := sha256.New()
	r := csv.NewReader(io.TeeReader(os.Stdin, hash))
	r.FieldsPerRecord = 3
	for {
		record, err := r.Read()
		if err == io.EOF {
			break
		}
		check(err)
		first, err := netip.ParseAddr(record[0])
		check(err)
		last, err := netip.ParseAddr(record[1])
		check(err)
		code := record[2]
		t := &v4
		if first.Is6() {
			t = &v6
		}
		if len(code) != 2 || last.BitLen() != first.BitLen() || last.Less(first) || !t.last.Less(first) || !last.Next().IsValid() {
			log.Fatalf("out-of-order or malformed record: %q", record)
		}
		// Add an explicit gap marker so unallocated IPs can never
		// inherit the previous allocation's country.
		if t.last.IsValid() && t.last.Next() != first {
			t.add(t.last.Next(), "ZZ")
		}
		t.add(first, code)
		t.last = last
	}
	fmt.Printf("user-country.csv SHA-256: %x\n", hash.Sum(nil))
	v4.save("ipv4.gz")
	v6.save("ipv6.gz")
}
