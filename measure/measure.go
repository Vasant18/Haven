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
//
// A sample of fewer than 16 values (ciphertext written out as binary digits, say)
// is judged on pairs of values as well, since "abab…" is as even as random bits
// and nothing like them; and it needs to be longer, since a short one says little.
func Random(b []byte) bool {
	if len(b) < MinRandom {
		return false
	}
	h, k := entropy(b)
	if k >= 16 {
		return h >= Uniform(k, len(b))-0.12
	}
	if k < 2 || len(b) < smallAlphabet {
		return false
	}
	return h >= Uniform(k, len(b))-0.05 && pairEntropy(b) >= Uniform(k*k, len(b)-1)-0.1
}

// smallAlphabet is the shortest sample of fewer than 16 values that Random judges.
const smallAlphabet = 4096

// pairEntropy is the entropy of b's overlapping pairs of bytes, in bits per pair.
func pairEntropy(b []byte) float64 {
	n := map[[2]byte]int{}
	for i := 0; i+1 < len(b); i++ {
		n[[2]byte{b[i], b[i+1]}]++
	}
	total := float64(len(b) - 1)
	h := 0.0
	for _, c := range n {
		p := float64(c) / total
		h -= p * math.Log2(p)
	}
	return h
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
