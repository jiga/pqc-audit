// Package labfeed fetches results from partner laboratories over mutual TLS. Fictional example code, not meant to
// run.
package labfeed

import "crypto/tls"

// Config is the client TLS configuration for every laboratory connection.
func Config(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
		// pinned in 2023 for one laboratory's load balancer
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
	}
}
