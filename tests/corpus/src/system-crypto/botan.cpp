#include <botan/hash.h>

auto digest() {
    return Botan::HashFunction::create("SHA-384");
}
