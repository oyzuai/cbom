//go:debug tlsmlkem=0

package main

import "net/http"

func main() {
	_ = http.ListenAndServeTLS(":8443", "server.crt", "server.key", nil)
}
