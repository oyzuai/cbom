// Connections with and without a check of the certificate. What each line has
// behind it is the answer for it, from the source and from the program.
package main

import (
	"crypto/tls"
	"errors"
	"os"
)

//go:noinline
func off() *tls.Config { return &tls.Config{InsecureSkipVerify: true} } // check: off

//go:noinline
func offLater() *tls.Config {
	config := &tls.Config{ServerName: os.Args[0]}
	config.InsecureSkipVerify = true // check: off
	return config
}

//go:noinline
func maybe(insecure bool) *tls.Config { return &tls.Config{InsecureSkipVerify: insecure} } // check: maybe

//go:noinline
func own() *tls.Config {
	return &tls.Config{
		InsecureSkipVerify: true, // check: maybe
		VerifyConnection:   func(tls.ConnectionState) error { return errors.New("no") },
	}
}

//go:noinline
func on() *tls.Config { return &tls.Config{ServerName: "a.example", MinVersion: tls.VersionTLS13} }

//go:noinline
func onSaid() *tls.Config { return &tls.Config{ServerName: os.Args[0], InsecureSkipVerify: false} }

type mine struct {
	before             [160]byte
	InsecureSkipVerify bool
}

//go:noinline
func other() *mine { return &mine{InsecureSkipVerify: true} }

func main() {
	configs := []*tls.Config{off(), offLater(), maybe(len(os.Args) > 3), own(), on(), onSaid()}
	// Many in one function, where the compiler uses the same register again.
	configs = append(configs,
		&tls.Config{InsecureSkipVerify: true}, // check: off
		&tls.Config{ServerName: os.Args[0]},
		&tls.Config{InsecureSkipVerify: len(os.Args) > 4}, // check: maybe
	)
	for _, config := range configs {
		if connection, err := tls.Dial("tcp", os.Args[1], config); err == nil {
			connection.Close()
		}
	}
	println(other().InsecureSkipVerify)
}
