#include <linux/if_alg.h>
#include <string.h>
#include <sys/socket.h>

int digest(int fd) {
    sockaddr_alg address = {};
    address.salg_family = AF_ALG;
    strcpy((char *)address.salg_type, "hash");
    strcpy((char *)address.salg_name, "hmac(sha1)");
    return bind(fd, (const struct sockaddr *)&address, sizeof(address));
}
