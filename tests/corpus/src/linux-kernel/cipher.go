package kernel

import linux "golang.org/x/sys/unix"

func configure(fd int) error {
	return linux.Bind(fd, &linux.SockaddrALG{Type: "skcipher", Name: "ecb(des3_ede)"})
}
