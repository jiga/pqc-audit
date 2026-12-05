/* Synthetic identity fixture. The caller hashes the device ID, nonce and protocol domain together. */
#include <stddef.h>
#include <mbedtls/ecdsa.h>

int identity_sign_challenge(mbedtls_ecdsa_context *device_key, const unsigned char digest[32],
                            unsigned char *signature, size_t capacity, size_t *written,
                            int (*rng)(void *, unsigned char *, size_t), void *rng_state)
{
    if (device_key == NULL || digest == NULL || signature == NULL || written == NULL || rng == NULL) {
        return -1;
    }
    *written = 0;
    return mbedtls_ecdsa_write_signature(device_key, MBEDTLS_MD_SHA256, digest, 32,
                                       signature, capacity, written, rng, rng_state);
}
