#include <sys/socket.h>

int connect_local() {
    return socket(AF_UNIX, SOCK_STREAM, 0);
}
