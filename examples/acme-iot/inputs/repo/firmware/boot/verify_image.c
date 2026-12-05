/* Synthetic secure-boot fixture. The caller supplies the immutable RSA trust anchor and SHA-256 image digest. */
#include <stddef.h>
#include <mbedtls/pk.h>

int boot_verify_image(mbedtls_pk_context *trust_anchor, const unsigned char digest[32],
                      const unsigned char *signature, size_t signature_length)
{
    if (trust_anchor == NULL || digest == NULL || signature == NULL || signature_length == 0) {
        return -1;
    }
    if (!mbedtls_pk_can_do(trust_anchor, MBEDTLS_PK_RSA)) {
        return -1;
    }
    return mbedtls_pk_verify(trust_anchor, MBEDTLS_MD_SHA256, digest, 32, signature, signature_length);
}
