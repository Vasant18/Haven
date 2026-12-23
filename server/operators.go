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
	// Readers may read everything a person can, and give an account of an
	// incident, and nothing else: the investigator's token is one.
	Readers map[string]string `json:"readers,omitempty"`
}

// The roles a person's token has.
const (
	RoleOperator = "operator"
	RoleReader   = "reader"
)

// AddOperator registers a person who may approve recoveries, and returns their
// token, shown once. Adding them again gives a new token and voids the old one.
func AddOperator(dir, name string) (string, error) { return addPerson(dir, name, RoleOperator) }

// AddReader registers one who may read, and give an account, and nothing else.
func AddReader(dir, name string) (string, error) { return addPerson(dir, name, RoleReader) }

func addPerson(dir, name, role string) (string, error) {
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
	delete(doc.Operators, name)
	delete(doc.Readers, name)
	if role == RoleReader {
		token = "hvr_" + hex.EncodeToString(b)
		doc.Readers[name] = hashToken(token)
	} else {
		doc.Operators[name] = hashToken(token)
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", err
	}
	return token, writeFile(filepath.Join(dir, operatorsFile), append(out, '\n'))
}

func loadOperators(dir string) (operatorsDoc, error) {
	doc := operatorsDoc{Operators: map[string]string{}, Readers: map[string]string{}}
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
	if doc.Readers == nil {
		doc.Readers = map[string]string{}
	}
	return doc, nil
}

// operator is the operator a token belongs to: a reader's is refused.
func (s *Server) operator(token string) (string, error) {
	name, role, err := s.person(token)
	if err == nil && role != RoleOperator {
		err = ErrNotOperator
	}
	return name, err
}

// person is the person a token belongs to, and their role, read from the file
// each time: one removed or given a new token is so at once.
func (s *Server) person(token string) (name, role string, err error) {
	if token == "" {
		return "", "", ErrNotOperator
	}
	doc, err := loadOperators(s.cfg.Dir)
	if err != nil {
		return "", "", err
	}
	h := hashToken(token)
	for r, people := range map[string]map[string]string{RoleOperator: doc.Operators, RoleReader: doc.Readers} {
		for n, want := range people {
			if subtle.ConstantTimeCompare([]byte(h), []byte(want)) == 1 {
				name, role = n, r
			}
		}
	}
	if name == "" {
		return "", "", ErrNotOperator
	}
	return name, role, nil
}

// ErrNotOperator is a token that is no operator's.
var ErrNotOperator = errors.New("an operator's token is needed")
