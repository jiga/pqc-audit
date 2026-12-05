/* Synthetic OTA fixture. The caller hashes the complete manifest and image before this signature check. */
#include <stddef.h>
#include <mbedtls/ecdsa.h>

int ota_verify_update(mbedtls_ecdsa_context *release_key, const unsigned char digest[32],
                      const unsigned char *signature, size_t signature_length)
{
    if (release_key == NULL || digest == NULL || signature == NULL || signature_length == 0) {
        return -1;
    }
    return mbedtls_ecdsa_read_signature(release_key, digest, 32, signature, signature_length);
}
