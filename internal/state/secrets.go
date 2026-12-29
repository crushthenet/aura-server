package state

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// SecretBox encrypts and decrypts app runtime configuration at rest using AES-256-GCM
// with a host-protected 0600 master key file (never stored in Git or synced config).
type SecretBox struct {
	key []byte
}

// OpenOrCreateSecretBox loads an existing 32-byte hex master key from path, or creates one with 0600 permissions.
func OpenOrCreateSecretBox(keyPath string) (*SecretBox, error) {
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		return nil, fmt.Errorf("secrets: mkdir: %w", err)
	}
	raw, err := os.ReadFile(keyPath)
	if err == nil {
		key, decErr := hex.DecodeString(strings.TrimSpace(string(raw)))
		if decErr != nil || len(key) != 32 {
			return nil, fmt.Errorf("secrets: invalid master key in %s", keyPath)
		}
		return &SecretBox{key: key}, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	encoded := hex.EncodeToString(key) + "\n"
	if err := os.WriteFile(keyPath, []byte(encoded), 0o600); err != nil {
		return nil, fmt.Errorf("secrets: write master key: %w", err)
	}
	return &SecretBox{key: key}, nil
}

func (b *SecretBox) Encrypt(plaintext []byte) (string, error) {
	block, err := aes.NewCipher(b.key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	ct := gcm.Seal(nonce, nonce, plaintext, nil)
	return "enc:v1:" + base64.StdEncoding.EncodeToString(ct), nil
}

func (b *SecretBox) Decrypt(encoded string) ([]byte, error) {
	if !strings.HasPrefix(encoded, "enc:v1:") {
		// Plaintext fallback for legacy unencrypted revisions (e.g. empty '{}').
		return []byte(encoded), nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(encoded, "enc:v1:"))
	if err != nil {
		return nil, fmt.Errorf("secrets: invalid base64 ciphertext: %w", err)
	}
	block, err := aes.NewCipher(b.key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(raw) < gcm.NonceSize() {
		return nil, errors.New("secrets: ciphertext too short")
	}
	nonce, ct := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	return gcm.Open(nil, nonce, ct, nil)
}
