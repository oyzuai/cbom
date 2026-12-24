// A client that chooses nothing.
package main

import (
	"crypto/tls"
	"os"
)

func main() {
	connection, err := tls.Dial("tcp", "127.0.0.1:"+os.Args[1], &tls.Config{ServerName: "example.com"})
	if err != nil {
		os.Exit(1)
	}
	connection.Close()
}
