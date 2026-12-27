package api

import (
	"errors"
	"fmt"
	"strings"
)

// The provisioning URI fits one QR Model 2 version 6-L symbol in byte mode.
// Its two Reed-Solomon blocks each contain 68 data and 18 parity codewords.
// A fixed profile keeps enrollment entirely local and dependency-free.
const qrSize = 41

func qrSVG(uri string) (string, error) {
	if len(uri) > 134 {
		return "", errors.New("2FA provisioning URI exceeds QR capacity")
	}
	// 0100 mode indicator, 8-bit length, payload, four zero terminator bits.
	data := [136]byte{0x40 | byte(len(uri)>>4), byte(len(uri) << 4)}
	for i, b := range []byte(uri) {
		data[i+1] |= b >> 4
		data[i+2] = b << 4
	}
	for i := len(uri) + 2; i < len(data); i++ {
		data[i] = [2]byte{0xec, 0x11}[(i-len(uri))&1]
	}
	a, b := qrParity(data[:68]), qrParity(data[68:])
	var stream []byte
	for i := range 68 {
		stream = append(stream, data[i], data[i+68])
	}
	for i := range 18 {
		stream = append(stream, a[i], b[i])
	}
	matrix := qrMatrix(stream)
	var svg strings.Builder
	svg.WriteString(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 49 49" width="245" height="245" shape-rendering="crispEdges"><rect width="49" height="49" fill="white"/><path fill="black" d="`)
	for y, row := range matrix {
		for x := 0; x < qrSize; {
			if !row[x] {
				x++
				continue
			}
			start := x
			for x < qrSize && row[x] {
				x++
			}
			fmt.Fprintf(&svg, "M%d %dh%dv1h-%dz", start+4, y+4, x-start, x-start)
		}
	}
	svg.WriteString(`"/></svg>`)
	return svg.String(), nil
}

// Arithmetic in GF(256) with primitive polynomial x^8+x^4+x^3+x^2+1.
func qrMul(a, b byte) byte {
	var product byte
	for b != 0 {
		if b&1 != 0 {
			product ^= a
		}
		hi := a & 0x80
		a <<= 1
		if hi != 0 {
			a ^= 0x1d
		}
		b >>= 1
	}
	return product
}

func qrParity(data []byte) [18]byte {
	var divisor, rem [18]byte
	divisor[17] = 1
	root := byte(1)
	for range divisor {
		for j := range divisor {
			divisor[j] = qrMul(divisor[j], root)
			if j < 17 {
				divisor[j] ^= divisor[j+1]
			}
		}
		root = qrMul(root, 2)
	}
	for _, b := range data {
		factor := b ^ rem[0]
		copy(rem[:], rem[1:])
		rem[17] = 0
		for j := range rem {
			rem[j] ^= qrMul(divisor[j], factor)
		}
	}
	return rem
}

func qrMatrix(stream []byte) [qrSize][qrSize]bool {
	const n = qrSize
	var m, reserved [n][n]bool
	set := func(x, y int, dark bool) {
		if x >= 0 && y >= 0 && x < n && y < n {
			m[y][x] = dark
			reserved[y][x] = true
		}
	}
	for i := range n {
		set(i, 6, i%2 == 0)
		set(6, i, i%2 == 0)
	}
	finder := func(x, y int) {
		for i := -4; i <= 4; i++ {
			for j := -4; j <= 4; j++ {
				dist := max(i, -i, j, -j)
				set(x+i, y+j, dist != 4 && dist != 2)
			}
		}
	}
	finder(3, 3)
	finder(n-4, 3)
	finder(3, n-4)
	for i := -2; i <= 2; i++ {
		for j := -2; j <= 2; j++ {
			set(34+i, 34+j, max(i, -i, j, -j) != 1)
		}
	}
	// BCH format word for error correction L, mask pattern 0.
	format := func(i int) bool { return 0x77c4&(1<<i) != 0 }
	for i := range 6 {
		set(8, i, format(i))
	}
	set(8, 7, format(6))
	set(8, 8, format(7))
	set(7, 8, format(8))
	for i := 9; i < 15; i++ {
		set(14-i, 8, format(i))
	}
	for i := range 8 {
		set(n-1-i, 8, format(i))
	}
	for i := 8; i < 15; i++ {
		set(8, n-15+i, format(i))
	}
	set(8, n-8, true)
	// Zigzag in column pairs, skipping the vertical timing pattern.
	bit := 0
	up := true
	for right := n - 1; right > 0; right -= 2 {
		if right == 6 {
			right--
		}
		for i := range n {
			y := i
			if up {
				y = n - 1 - i
			}
			for x := right; x >= right-1; x-- {
				if reserved[y][x] {
					continue
				}
				dark := bit < len(stream)*8 && stream[bit/8]&(0x80>>(bit%8)) != 0
				m[y][x] = dark != ((x+y)%2 == 0)
				bit++
			}
		}
		up = !up
	}
	return m
}
