package main

// RSA key pair for 2026 Tachyon encrypted sessions. The client encrypts its
// handshake blobs (AI/AT/VB/CKA/CIA/CPK) to the public key embedded in the
// patched client; the server decrypts them with the matching private key.
//
// data/voicekeys.json holds both keys. It is generated once when absent and
// never overwritten: a new key pair breaks every patched client.

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
)

type voiceKeysFile struct {
	PublicKey  string `json:"publicKey"`
	PrivateKey string `json:"privateKey"`
	Modulus    string `json:"modulus"` // base64 big-endian modulus (for the client patch)
	Exponent   int    `json:"exponent"`
}

// voiceKeys is the loaded 2026 RSA key pair; nil disables 2026 sessions.
var voiceKeys *rsa.PrivateKey

func voiceKeysPath() string {
	return filepath.Join(DataDir, "voicekeys.json")
}

// loadOrCreateVoiceKeys reads data/voicekeys.json or generates a new pair when
// the file is missing. It returns the private key (the public key is derived).
func loadOrCreateVoiceKeys() (*rsa.PrivateKey, error) {
	path := voiceKeysPath()
	raw, err := os.ReadFile(path)
	if err != nil {
		if !os.IsNotExist(err) {
			return nil, err
		}
		fmt.Println("Voice keys not present, Regenerating")
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, err
		}
		privDER := x509.MarshalPKCS1PrivateKey(key)
		pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
		if err != nil {
			return nil, err
		}
		f := voiceKeysFile{
			PublicKey:  string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})),
			PrivateKey: string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: privDER})),
			Modulus:    base64.StdEncoding.EncodeToString(key.PublicKey.N.FillBytes(make([]byte, (key.PublicKey.N.BitLen()+7)/8))),
			Exponent:   key.PublicKey.E,
		}
		data, err := json.MarshalIndent(f, "", "  ")
		if err != nil {
			return nil, err
		}
		data = append(data, '\n')
		if err := writeFileAtomicChecked(path, data); err != nil {
			return nil, err
		}
		fmt.Println("Voice keys saved to data/voicekeys.json")
		return key, nil
	}
	var f voiceKeysFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	block, _ := pem.Decode([]byte(f.PrivateKey))
	if block == nil {
		return nil, errors.New("voicekeys.json: privateKey is not PEM")
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("voicekeys.json: parse privateKey: %w", err)
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("voicekeys.json: privateKey is not RSA")
	}
	return key, nil
}

// writeFileAtomicChecked is writeFileAtomic without the panic, for the key
// file where a failure should be reported to the caller.
func writeFileAtomicChecked(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// voiceKeysModulusHex returns the modulus as hex for client-patch tooling.
func voiceKeysModulusHex(key *rsa.PrivateKey) string {
	return new(big.Int).Set(key.PublicKey.N).Text(16)
}
