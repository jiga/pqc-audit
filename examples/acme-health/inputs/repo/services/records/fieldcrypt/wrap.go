// Package fieldcrypt encrypts patient-record fields. Each record gets a fresh AES-256-GCM data key, wrapped with
// the clinical RSA-3072 key (RSA-OAEP, SHA-256); the EHR unwraps it through Cloud KMS. Records are kept for 25
// years or more. Fictional example code, not meant to run.
package fieldcrypt

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
)

// WrapDataKey wraps a record's data key for storage next to the encrypted fields.
func WrapDataKey(pub *rsa.PublicKey, dataKey []byte) ([]byte, error) {
	return rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, dataKey, []byte("phi-field"))
}
