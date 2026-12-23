package server

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/Vasant18/haven/asset"
)

// operatorsFile holds the people who may approve a recovery: each one's name and
// the SHA-256 of their token. It is apart from the hosts, whose tokens approve
// nothing.
const operatorsFile = "operators.json"

type operatorsDoc struct {
	Operators map[string]string `json:"operators"`
}

// AddOperator registers a person who may approve recoveries, and returns their
// token, shown once. Adding them again gives a new token and voids the old one.
func AddOperator(dir, name string) (string, error) {
	if err := asset.CheckName(name); err != nil {
		return "", err
	}
	if _, err := loadHosts(dir); err != nil {
		return "", err
	}
	doc, err := loadOperators(dir)
	if err != nil {
		return "", err
	}
	b := make([]byte, 32)
	rand.Read(b)
	token := "hvo_" + hex.EncodeToString(b)
	doc.Operators[name] = hashToken(token)
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", err
	}
	return token, writeFile(filepath.Join(dir, operatorsFile), append(out, '\n'))
}

func loadOperators(dir string) (operatorsDoc, error) {
	doc := operatorsDoc{Operators: map[string]string{}}
	b, err := os.ReadFile(filepath.Join(dir, operatorsFile))
	if errors.Is(err, fs.ErrNotExist) {
		return doc, nil
	}
	if err != nil {
		return doc, err
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return doc, fmt.Errorf("%s: %w", operatorsFile, err)
	}
	if doc.Operators == nil {
		doc.Operators = map[string]string{}
	}
	return doc, nil
}

// operator is the person a token belongs to, read from the file each time: an
// operator removed or given a new token is so at once.
func (s *Server) operator(token string) (string, error) {
	if token == "" {
		return "", ErrNotOperator
	}
	doc, err := loadOperators(s.cfg.Dir)
	if err != nil {
		return "", err
	}
	h := hashToken(token)
	found := ""
	for name, want := range doc.Operators {
		if subtle.ConstantTimeCompare([]byte(h), []byte(want)) == 1 {
			found = name
		}
	}
	if found == "" {
		return "", ErrNotOperator
	}
	return found, nil
}

// ErrNotOperator is a token that is no operator's.
var ErrNotOperator = errors.New("an operator's token is needed")
