// Package consent signs patients' consent records. A signature must still verify as long as the record is kept.
// Fictional example code, not meant to run.
package consent

import "crypto/ed25519"

// Sign signs a canonical consent record.
func Sign(priv ed25519.PrivateKey, record []byte) []byte {
	return ed25519.Sign(priv, record)
}
