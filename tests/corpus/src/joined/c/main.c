// A program that is planted twice: as this source, and as what ships of it.
#include "shipped.h"

int main(int count, char **arguments) {
	unsigned char out[EVP_MAX_MD_SIZE];
	return seal(arguments[0], out) + login(arguments[0]) > count;
}
