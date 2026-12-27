package main

import "crypto/tls"

func main() {
	_, _ = tls.Dial("tcp", "127.0.0.1:443", &tls.Config{MinVersion: tls.VersionTLS12})
}
