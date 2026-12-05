/* Alternative synthetic identity port. The caller supplies a provisioned verification key handle. */
#include <stddef.h>
#include <psa/crypto.h>

psa_status_t identity_verify_challenge(psa_key_id_t key, const unsigned char digest[32],
                                       const unsigned char *signature, size_t signature_length)
{
    if (digest == NULL || signature == NULL || signature_length == 0) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    return psa_verify_hash(key, PSA_ALG_ECDSA(PSA_ALG_SHA_256), digest, 32, signature, signature_length);
}
