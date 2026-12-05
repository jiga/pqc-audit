/* Synthetic TLS configuration fixture. This profile limits the sensor to TLS 1.2. */
#include <mbedtls/ssl.h>

void sensor_tls_profile(mbedtls_ssl_config *config)
{
    static const int suites[] = {
        MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        0
    };
    mbedtls_ssl_conf_ciphersuites(config, suites);
    mbedtls_ssl_conf_min_tls_version(config, MBEDTLS_SSL_VERSION_TLS1_2);
    mbedtls_ssl_conf_max_tls_version(config, MBEDTLS_SSL_VERSION_TLS1_2);
}
