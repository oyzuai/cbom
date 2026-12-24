#include "shipped.h"

namespace app {
class Auth {
public:
	int login(const char *text);
};

int Auth::login(const char *text) {
	const char *digest = "SHA384";
	unsigned char out[EVP_MAX_MD_SIZE];
	unsigned int length = 0;
	return EVP_Digest(text, 1, out, &length, EVP_get_digestbyname(digest), nullptr); // ships: yes
}
}  // namespace app

int login(const char *text) {
	return app::Auth().login(text);
}
