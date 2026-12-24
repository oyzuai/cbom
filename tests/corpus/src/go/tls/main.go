// A server that leaves the choice of groups to Go.
package main

import "net/http"

func main() {
	_ = http.ListenAndServeTLS(":8443", "server.crt", "server.key", nil)
}
