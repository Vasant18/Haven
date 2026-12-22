package analyze

import "strings"

// A ransom note is told by its words: one that names a way to pay or a way to
// reach the attacker, and enough of the rest. A README that says how to restore
// files from a backup has the rest and none of the first.
var (
	strongWords = []string{"decrypt", "bitcoin", "btc", "monero", "xmr", "ransom", ".onion", "tor browser"}
	otherWords  = []string{"encrypted", "private key", "payment", "your files", "unique id", "do not rename",
		"recover", "restore", "wallet", "deadline", "price", "contact us"}
)

// noteWords counts the strong and the other words a text has, each once.
func noteWords(text string) (strong, other int) {
	t := strings.ToLower(text)
	for _, w := range strongWords {
		if strings.Contains(t, w) {
			strong++
		}
	}
	for _, w := range otherWords {
		if strings.Contains(t, w) {
			other++
		}
	}
	return strong, other
}

// looksLikeNote is a text with at least one strong word and three words in all.
func looksLikeNote(text string) bool {
	s, o := noteWords(text)
	return s >= 1 && s+o >= 3
}
