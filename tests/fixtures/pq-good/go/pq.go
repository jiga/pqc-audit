package main

import (
	"crypto/mlkem"
	"crypto/tls"
)

func kem() {
	dk, _ := mlkem.GenerateKey1024()
	_ = dk
}

var cfg = &tls.Config{
	MinVersion:       tls.VersionTLS13,
	CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024},
}

func main() { kem(); _ = cfg }
