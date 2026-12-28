package local

type Address struct {
	Type string
	Name string
}

var local = Address{Type: "unix", Name: "local.sock"}
