// A program without any cryptography.
#include <stdio.h>

int main(int count, char **arguments) {
	return printf("hello, %s\n", arguments[count - 1]) < 0;
}
