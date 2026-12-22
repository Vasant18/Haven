package server

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/Vasant18/haven/asset"
	"github.com/Vasant18/haven/canary"
)

// The control plane's directory.
const (
	assetsDir  = "assets"
	hostsFile  = "hosts.json"
	canaryFile = "canary.key"
)

type hostsDoc struct {
	// Hosts maps a host's name to the SHA-256 of its token, in hex.
	Hosts map[string]string `json:"hosts"`
}

// Init makes a control plane's directory: an empty registry, no hosts, and a
// canary secret. It refuses a directory that has one already.
func Init(dir string) error {
	if err := os.MkdirAll(filepath.Join(dir, assetsDir), 0o700); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(dir, canaryFile)); err == nil {
		return fmt.Errorf("%s holds a control plane already", dir)
	}
	secret := make([]byte, canary.SecretSize)
	rand.Read(secret)
	if err := writeNew(filepath.Join(dir, canaryFile), secret); err != nil {
		return err
	}
	return saveHosts(dir, hostsDoc{Hosts: map[string]string{}})
}

// AddHost registers a host and returns its token, which is shown once: the control
// plane keeps only its hash. Adding a host again gives it a new token and voids the
// old one.
func AddHost(dir, name string) (string, error) {
	if err := asset.CheckName(name); err != nil {
		return "", err
	}
	doc, err := loadHosts(dir)
	if err != nil {
		return "", err
	}
	b := make([]byte, 32)
	rand.Read(b)
	token := "hv_" + hex.EncodeToString(b)
	doc.Hosts[name] = hashToken(token)
	return token, saveHosts(dir, doc)
}

func hashToken(token string) string {
	s := sha256.Sum256([]byte(token))
	return hex.EncodeToString(s[:])
}

func loadHosts(dir string) (hostsDoc, error) {
	var doc hostsDoc
	b, err := os.ReadFile(filepath.Join(dir, hostsFile))
	if errors.Is(err, fs.ErrNotExist) {
		return doc, fmt.Errorf("%s is not a control plane's directory (haven-server init makes one)", dir)
	}
	if err != nil {
		return doc, err
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return doc, fmt.Errorf("%s: %w", hostsFile, err)
	}
	if doc.Hosts == nil {
		doc.Hosts = map[string]string{}
	}
	for name, h := range doc.Hosts {
		if asset.CheckName(name) != nil || len(h) != 64 {
			return doc, fmt.Errorf("%s: the host %q", hostsFile, name)
		}
	}
	return doc, nil
}

func saveHosts(dir string, doc hostsDoc) error {
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(filepath.Join(dir, hostsFile), append(b, '\n'))
}

// host is the host a bearer token belongs to, if any.
func (d hostsDoc) host(header string) (string, bool) {
	token, ok := strings.CutPrefix(header, "Bearer ")
	if !ok || token == "" {
		return "", false
	}
	h := hashToken(token)
	found := ""
	for name, want := range d.Hosts {
		if subtle.ConstantTimeCompare([]byte(h), []byte(want)) == 1 {
			found = name
		}
	}
	return found, found != ""
}

func writeNew(p string, data []byte) error {
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// writeFile replaces p with data, so that a crash leaves the old file or the new.
func writeFile(p string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(p), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), p)
}
