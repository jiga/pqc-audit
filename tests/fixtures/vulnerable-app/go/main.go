package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
)

func keys() {
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_ = sha1.Sum([]byte("x"))
	_, _ = rk, ek
}

var cfg = &tls.Config{
	MinVersion:       tls.VersionTLS10,
	CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
}

func main() { keys(); _ = cfg }
