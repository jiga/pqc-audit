/* Fictional vendor source excerpt. A vendor release and radio certification control deployment. */
#include <stddef.h>
#include <mbedtls/ecdh.h>

int radio_session_secret(mbedtls_ecdh_context *exchange,
                         unsigned char *secret, size_t capacity, size_t *written,
                         int (*rng)(void *, unsigned char *, size_t), void *rng_state)
{
    if (exchange == NULL || secret == NULL || written == NULL || rng == NULL) {
        return -1;
    }
    *written = 0;
    return mbedtls_ecdh_calc_secret(exchange, written, secret, capacity, rng, rng_state);
}
