/* Alternative synthetic OTA port. The return code and the signature result are separate checks. */
#include <stddef.h>
#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/ecc.h>

int ota_verify_wolfcrypt(ecc_key *release_key, const byte digest[32],
                         const byte *signature, word32 signature_length)
{
    int verified = 0;
    int rc;
    if (release_key == NULL || digest == NULL || signature == NULL || signature_length == 0) {
        return -1;
    }
    rc = wc_ecc_verify_hash(signature, signature_length, digest, 32, &verified, release_key);
    if (rc != 0) {
        return rc;
    }
    return verified == 1 ? 0 : -1;
}
