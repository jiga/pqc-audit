#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>

int setup(void) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_min_proto_version(ctx, TLS1_VERSION);
    SSL_CTX_set1_groups_list(ctx, "X25519:P-256");
    EVP_PKEY *k = EVP_RSA_gen(2048);
    const EVP_CIPHER *c = EVP_des_ede3_cbc();
    return k != NULL && c != NULL;
}
