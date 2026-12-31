#include <oqs/oqs.h>
#include "wolfssl/wolfcrypt/mlkem.h"
#include <wolfssl/wolfcrypt/dilithium.h>
#include <wolfssl/wolfcrypt/lms.h>
#include <wolfssl/wolfcrypt/xmss.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
void demo(void) {
    OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    OQS_SIG_ml_dsa_65_new();
    wc_MlKemKey_Init(0, WC_ML_KEM_512, 0, 0);
    OQS_SIG_STFL_new(OQS_SIG_STFL_alg_lms_sha256_h5_w1);
    wc_MlDsaKey_SetParams(k, WC_ML_DSA_87);
    wc_LmsKey_SetLmsParm(k, WC_LMS_PARM_SHA256_192_L1_H20_W2);
    wc_XmssKey_SetParamStr(k, "XMSS-SHA2_10_256");
    EVP_KEM_fetch(0, "ML-KEM-1024", 0);
    EVP_SIGNATURE_fetch(0, "ML-DSA-44", 0);
    EVP_SIGNATURE_fetch(0, "SLH-DSA-SHA2-128s", 0);
    SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768");
}
