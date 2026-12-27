#include <linux/if_alg.h>
#include <sys/socket.h>

static const struct sockaddr_alg address = {
    .salg_family = AF_ALG,
    .salg_type = "skcipher",
    .salg_name = "cbc(aes)",
};

int main(void) {
    int fd = socket(AF_ALG, SOCK_SEQPACKET, 0);
    return bind(fd, (const struct sockaddr *)&address, sizeof(address));
}
