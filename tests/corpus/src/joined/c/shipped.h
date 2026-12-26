#pragma once
#include <openssl/evp.h>

#ifdef __cplusplus
extern "C" {
#endif
int seal(const char *text, unsigned char *out);
int old_password(const char *text, unsigned char *out);
int login(const char *text);
#ifdef __cplusplus
}
#endif
