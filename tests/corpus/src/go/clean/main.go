// It uses no cryptography at all, and says words that sound like it.
package main

import (
	"fmt"
	"os"
	"strings"
)

func main() {
	fmt.Println(strings.ToUpper("rsa, aes and md5 are only words here"), len(os.Args))
}
