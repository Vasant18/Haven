// Package measure says how random a piece of data is. It is the test Rewind's
// detector uses, kept here so that Haven needs nothing but ARK.
package measure

import "math"

// Sample is how much of a file is measured: its first 64 KiB.
const Sample = 64 << 10

// MinRandom is the shortest sample Random judges. Measured on source files, docs
// and configs: 2.8% of 128-byte pieces look random, none from 256 up, while random
// bytes and their base64 and hex are all caught from 256.
const MinRandom = 256

// Random reports whether b looks like random data: as uniform over the byte values
// it uses as random data would be. Measuring against its own alphabet catches
// ciphertext written as base64 or hex too, which never looks random byte by byte.
// Code, prose and JSON sit well below uniform.
func Random(b []byte) bool {
	if len(b) < MinRandom {
		return false
	}
	h, k := entropy(b)
	return k >= 16 && h >= Uniform(k, len(b))-0.12
}

// Entropy is the Shannon entropy of b in bits per byte.
func Entropy(b []byte) float64 {
	h, _ := entropy(b)
	return h
}

func entropy(b []byte) (h float64, symbols int) {
	if len(b) == 0 {
		return 0, 0
	}
	var n [256]int
	for _, x := range b {
		n[x]++
	}
	for _, c := range n {
		if c > 0 {
			symbols++
			p := float64(c) / float64(len(b))
			h -= p * math.Log2(p)
		}
	}
	return h, symbols
}

// Uniform is about what Entropy gives for n bytes drawn evenly from k values: short
// of log2(k), because a short sample is never quite even.
func Uniform(k, n int) float64 {
	if k < 1 || n < 1 {
		return 0
	}
	return math.Log2(float64(k)) - float64(k-1)/(2*float64(n)*math.Ln2)
}
