package main

import "crypto/tls"

//go:noinline
func choose(config *tls.Config) {
	config.CurvePreferences = []tls.CurveID{tls.CurveP256}
}

func main() {
	config := new(tls.Config)
	choose(config)
	_, _ = tls.Dial("tcp", "127.0.0.1:443", config)
}
