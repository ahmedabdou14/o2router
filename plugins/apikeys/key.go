package apikeys

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"hash/crc32"
	"math/big"
	"strings"
)

// Secret layout: Prefix, then the random body and its CRC32, each base62 encoded
// and left padded to a fixed width so the length alone rejects most garbage.
const (
	Prefix      = "sk-inl-"
	IDPrefix    = "inlk_"
	bodyLen     = 43 // ceil(256 / log2(62))
	checksumLen = 6  // ceil(32 / log2(62))
	SecretLen   = len(Prefix) + bodyLen + checksumLen
)

const base62Alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// GenerateKey returns a new secret and the SHA-256 hex digest an operator stores
// in place of it.
func GenerateKey() (secret, hash string, err error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", "", err
	}
	body := base62(raw[:], bodyLen)
	secret = Prefix + body + checksum(body)
	return secret, HashKey(secret), nil
}

// HashKey is the lookup digest of a secret.
func HashKey(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// IsWellFormed validates the secret's shape and checksum offline, so random or
// truncated values are refused before any store lookup.
func IsWellFormed(secret string) bool {
	if len(secret) != SecretLen || !strings.HasPrefix(secret, Prefix) {
		return false
	}
	rest := secret[len(Prefix):]
	for i := range len(rest) {
		if strings.IndexByte(base62Alphabet, rest[i]) < 0 {
			return false
		}
	}
	body := rest[:bodyLen]
	return rest[bodyLen:] == checksum(body)
}

func checksum(body string) string {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], crc32.ChecksumIEEE([]byte(body)))
	return base62(b[:], checksumLen)
}

func base62(raw []byte, width int) string {
	n := new(big.Int).SetBytes(raw)
	out := make([]byte, width)
	base := big.NewInt(62)
	mod := new(big.Int)
	for i := width - 1; i >= 0; i-- {
		n.DivMod(n, base, mod)
		out[i] = base62Alphabet[mod.Int64()]
	}
	return string(out)
}
