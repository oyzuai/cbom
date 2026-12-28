package main

import (
	"crypto/tls"
	"log"
)

func main() {
	config := &tls.Config{
		CurvePreferences: []tls.CurveID{tls.CurveP256},
	}
	listener, err := tls.Listen("tcp", ":8443", config)
	if err != nil {
		log.Fatal(err)
	}
	conn, err := listener.Accept()
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()
	if err := conn.(*tls.Conn).Handshake(); err != nil {
		log.Fatal(err)
	}
}
