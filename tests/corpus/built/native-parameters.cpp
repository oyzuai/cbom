#include <oqs/oqs.h>
#include "wolfssl/wolfcrypt/mlkem.h"
#include <openssl/evp.h>
#include <openssl/ssl.h>
void demo(void) {
    OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    OQS_SIG_ml_dsa_65_new();
    wc_MlKemKey_Init(0, WC_ML_KEM_512, 0, 0);
    EVP_SIGNATURE_fetch(0, "SLH-DSA-SHA2-128s", 0);
    SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768");
}
