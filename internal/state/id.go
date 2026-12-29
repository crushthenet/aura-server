package state

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"
)

// NewID generates a globally unique, prefix-tagged identifier.
func NewID(prefix string) string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%s_%x", prefix, time.Now().UTC().UnixNano())
	}
	return fmt.Sprintf("%s_%s", prefix, hex.EncodeToString(b[:]))
}

// NowUTC returns the current UTC timestamp formatted as RFC3339Nano.
func NowUTC() string {
	return time.Now().UTC().Format(time.RFC3339Nano)
}

// HashToken returns the lowercase hex SHA-256 hash of a raw API token.
func HashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// GenerateToken creates a new high-entropy API token with the aura_tok_ prefix.
func GenerateToken() (string, error) {
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "aura_tok_" + hex.EncodeToString(b[:]), nil
}
