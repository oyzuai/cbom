package main

import (
	"crypto/tls"
	"os"
)

//go:noinline
func transport() *tls.Config {
	var curves []tls.CurveID
	if os.Getenv("FIRST") != "" && os.Getenv("SECOND") != "" {
		curves = []tls.CurveID{tls.CurveP256}
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, CurvePreferences: curves}
}

func main() {
	_, _ = tls.Dial("tcp", "127.0.0.1:443", transport())
}
