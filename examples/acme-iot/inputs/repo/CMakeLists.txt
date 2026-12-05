# Synthetic dependency declaration. The audit reads this file without a build or a download.
cmake_minimum_required(VERSION 3.18)
project(acme_iot_fixture LANGUAGES C)
find_path(MBEDTLS_INCLUDE_DIR mbedtls/ecdh.h REQUIRED)
find_library(MBEDCRYPTO_LIBRARY mbedcrypto REQUIRED)
find_library(MBEDTLS_LIBRARY mbedtls REQUIRED)
add_library(acme_iot_fixture STATIC
    firmware/telemetry/key_exchange.c
    firmware/legacy/key_exchange.c
    modules/radio/reference_key_exchange.c
    modules/radio/host_commands.c
    firmware/boot/verify_image.c
    firmware/ota/verify_update.c
    firmware/identity/sign_challenge.c
    firmware/config/tls_profile.c
)
target_include_directories(acme_iot_fixture PRIVATE ${MBEDTLS_INCLUDE_DIR})
target_link_libraries(acme_iot_fixture PUBLIC ${MBEDTLS_LIBRARY} ${MBEDCRYPTO_LIBRARY})
target_compile_features(acme_iot_fixture PRIVATE c_std_99)
