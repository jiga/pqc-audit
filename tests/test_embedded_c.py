"""Embedded C cryptography: mbed TLS, PSA Crypto, wolfCrypt, MCUboot settings and symmetric asset rows. Each test pairs
the detected (or corrected) case with a control that must stay as it is. examples/acme-iot/SCANNER_GAPS.md records the
gaps that these rules close."""
import unittest

import helpers  # sets the engine import path

from pqcaudit.context import asset_findings
from pqcaudit.model import PQ_SAFE, QUANTUM_VULNERABLE, UNKNOWN, WEAK_SYMMETRIC
from pqcaudit.scanners.code import scan_code
from pqcaudit.scanners.configs import scan_config


def found(source, path="src/crypto.c"):
    return [(f.rule_id, f.line, f.algorithm, f.primitive, f.function) for f in scan_code(source, path, ["c"])]


SIG = ("signature", "authentication")
KEX = ("key-agreement", "key-establishment")
PKE = ("pke", "key-establishment")


class MbedtlsOperations(unittest.TestCase):
    def test_rsa_encryption_is_key_transport_and_signatures_stay_signatures(self):
        source = ("mbedtls_rsa_rsaes_oaep_encrypt(rsa, rng, p, label, n, len, in, out);\n"
                  "mbedtls_rsa_pkcs1_decrypt(rsa, rng, p, &olen, in, out, size);\n"
                  "mbedtls_rsa_rsaes_pkcs1_v15_encrypt(rsa, rng, p, len, in, out);\n"
                  "mbedtls_rsa_pkcs1_sign(rsa, rng, p, MBEDTLS_MD_SHA256, 32, hash, sig);\n"
                  "mbedtls_rsa_rsassa_pss_verify_ext(rsa, md, 32, hash, mgf, salt, sig);\n"
                  "mbedtls_rsa_gen_key(rsa, rng, p, 3072, 65537);\n")
        self.assertEqual(found(source), [("C-MBEDTLS", 1, "RSA") + PKE, ("C-MBEDTLS", 2, "RSA") + PKE,
                                         ("C-MBEDTLS", 3, "RSA") + PKE, ("C-MBEDTLS", 4, "RSA") + SIG,
                                         ("C-MBEDTLS", 5, "RSA") + SIG, ("C-MBEDTLS", 6, "RSA") + SIG])
        self.assertEqual(scan_code(source, "src/crypto.c", ["c"])[5].key_size, 3072)

    def test_ecdsa_ecdh_and_dhm_operations(self):
        source = ("mbedtls_ecdsa_genkey(&ctx, MBEDTLS_ECP_DP_SECP384R1, rng, p);\n"
                  "mbedtls_ecdsa_write_signature(&ctx, md, hash, 32, sig, size, &len, rng, p);\n"
                  "mbedtls_ecdsa_read_signature_restartable(&ctx, hash, 32, sig, len, &rs);\n"
                  "mbedtls_ecdsa_sign_det_ext(&grp, &r, &s, &d, hash, 32, md, rng, p);\n"
                  "mbedtls_ecdh_make_public(&ecdh, &olen, buf, size, rng, p);\n"
                  "mbedtls_ecdh_compute_shared(&grp, &z, &q, &d, rng, p);\n"
                  "mbedtls_dhm_calc_secret(&dhm, out, size, &olen, rng, p);\n")
        self.assertEqual(found(source), [("C-MBEDTLS", 1, "ECDSA") + SIG, ("C-MBEDTLS", 2, "ECDSA") + SIG,
                                         ("C-MBEDTLS", 3, "ECDSA") + SIG, ("C-MBEDTLS", 4, "ECDSA") + SIG,
                                         ("C-MBEDTLS", 5, "ECDH") + KEX, ("C-MBEDTLS", 6, "ECDH") + KEX,
                                         ("C-MBEDTLS", 7, "DH") + KEX])
        self.assertEqual(scan_code(source, "src/crypto.c", ["c"])[0].curve, "P-384")

    def test_controls_set_up_and_clean_up_are_not_uses(self):
        source = ("mbedtls_ecdsa_init(&ctx);\nmbedtls_ecdsa_free(&ctx);\nmbedtls_ecdsa_from_keypair(&ctx, &kp);\n"
                  "mbedtls_ecdh_init(&ecdh);\nmbedtls_ecdh_setup(&ecdh, MBEDTLS_ECP_DP_SECP256R1);\n"
                  "mbedtls_rsa_init(&rsa);\nmbedtls_rsa_import(&rsa, &n, NULL, NULL, NULL, &e);\n"
                  "mbedtls_rsa_free(&rsa);\nmbedtls_dhm_init(&dhm);\nmbedtls_dhm_free(&dhm);\n"
                  "mbedtls_rsa_get_len(&rsa);\nmbedtls_ecdh_can_do(id);\n")
        self.assertEqual(found(source), [])


class MbedtlsGenericPublicKey(unittest.TestCase):
    def test_unknown_key_reports_a_classical_signature(self):
        source = "int sign(mbedtls_pk_context *k)\n{\n    return mbedtls_pk_sign(k, md, h, 32, s, n, &l, rng, p);\n}\n"
        self.assertEqual(found(source), [("C-MBEDTLS-PK", 3, "RSA/ECDSA") + SIG])
        f = scan_code(source, "src/crypto.c", ["c"])[0]
        self.assertEqual((f.status, f.confidence), (QUANTUM_VULNERABLE, "medium"))

    def test_key_type_in_the_same_function(self):
        source = ("int rsa_check(mbedtls_pk_context *k)\n{\n    if (!mbedtls_pk_can_do(k, MBEDTLS_PK_RSA)) {\n"
                  "        return -1;\n    }\n    return mbedtls_pk_verify(k, md, h, 32, s, n);\n}\n"
                  "int ec_check(mbedtls_pk_context *k)\n{\n    const mbedtls_ecp_keypair *ec = mbedtls_pk_ec(*k);\n"
                  "    return ec ? mbedtls_pk_sign_restartable(k, md, h, 32, s, n, &l, rng, p, NULL) : -1;\n}\n"
                  "int pss(mbedtls_pk_context *k) { return mbedtls_pk_verify_ext(MBEDTLS_PK_RSASSA_PSS, o, k, md, h, "
                  "32, s, n); }\n")
        self.assertEqual(found(source), [("C-MBEDTLS-PK", 6, "RSA") + SIG, ("C-MBEDTLS-PK", 11, "ECDSA") + SIG,
                                         ("C-MBEDTLS-PK", 13, "RSA") + SIG])
        fs = scan_code(source, "src/crypto.c", ["c"])
        self.assertIn("MBEDTLS_PK_RSA", fs[0].evidence)
        self.assertEqual([f.title for f in fs], ["mbed TLS public-key signature (RSA key)",
                                                 "mbed TLS public-key signature (EC key)",
                                                 "mbed TLS public-key signature (RSA key)"])

    def test_controls_other_functions_both_families_and_strings(self):
        source = ("int pick(mbedtls_pk_context *k) { return mbedtls_pk_get_type(k) == MBEDTLS_PK_ECKEY; }\n"
                  "int sign(mbedtls_pk_context *k)\n{\n    return mbedtls_pk_sign(k, md, h, 32, s, n, &l, rng, p);\n}\n"
                  "int any(mbedtls_pk_context *k)\n{\n    if (mbedtls_pk_can_do(k, MBEDTLS_PK_RSA)) { log(\"}\"); }\n"
                  "    if (mbedtls_pk_can_do(k, MBEDTLS_PK_ECDSA)) { log(\"{\"); }\n"
                  "    return mbedtls_pk_verify(k, md, h, 32, s, n);\n}\n"
                  "int dh(mbedtls_pk_context *k)\n{\n"
                  "    if (mbedtls_pk_can_do(k, MBEDTLS_PK_ECKEY_DH)) { return -1; }\n"
                  "    return mbedtls_pk_verify(k, md, h, 32, s, n);\n}\n"
                  "int setup(void) { mbedtls_pk_init(&k); mbedtls_pk_free(&k); return 0; }\n")
        self.assertEqual(found(source), [("C-MBEDTLS-PK", 4, "RSA/ECDSA") + SIG,
                                         ("C-MBEDTLS-PK", 10, "RSA/ECDSA") + SIG,
                                         ("C-MBEDTLS-PK", 15, "RSA/ECDSA") + SIG])

    def test_encryption_is_rsa_key_transport(self):
        source = ("mbedtls_pk_encrypt(k, in, n, out, &olen, size, rng, p);\n"
                  "mbedtls_pk_decrypt(k, in, n, out, &olen, size, rng, p);\n")
        self.assertEqual(found(source), [("C-MBEDTLS-PK-ENCRYPT", 1, "RSA") + PKE,
                                         ("C-MBEDTLS-PK-ENCRYPT", 2, "RSA") + PKE])

    def test_declarations_are_not_uses(self):
        source = "int mbedtls_pk_verify(mbedtls_pk_context *ctx, int md, const unsigned char *h);\n"
        self.assertEqual(found(source, "include/mbedtls/pk.h"), [])


class MbedtlsEcKeyGeneration(unittest.TestCase):
    def test_key_generation_with_the_group_on_the_line(self):
        source = ("mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, &key, rng, p);\n"
                  "mbedtls_ecp_gen_keypair(&grp, &d, &q, rng, p);\n")
        fs = scan_code(source, "src/keys.c", ["c"])
        self.assertEqual([(f.rule_id, f.algorithm, f.curve) for f in fs],
                         [("C-MBEDTLS-ECP", "ECDSA", "P-256"), ("C-MBEDTLS-ECP", "ECDSA", None)])

    def test_a_file_that_derives_and_never_signs_uses_the_key_for_ecdh(self):
        keygen = "mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, &key, rng, p);\n"
        derive = "mbedtls_ecdh_calc_secret(&ecdh, &olen, out, size, rng, p);\n"
        sign = "mbedtls_ecdsa_write_signature(&ctx, md, hash, 32, sig, size, &len, rng, p);\n"
        for source, algorithm in ((keygen + derive, "ECDH"), (keygen + derive + sign, "ECDSA"), (keygen, "ECDSA")):
            with self.subTest(source=source):
                f = next(f for f in scan_code(source, "src/keys.c", ["c"]) if f.rule_id == "C-MBEDTLS-ECP")
                self.assertEqual(f.algorithm, algorithm)

    def test_controls_other_ecp_calls(self):
        source = "mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1);\nmbedtls_ecp_keypair_init(&kp);\n"
        self.assertEqual(found(source), [])


class PsaCrypto(unittest.TestCase):
    def test_classical_algorithm_arguments(self):
        source = ("psa_verify_hash(key, PSA_ALG_ECDSA(PSA_ALG_SHA_256), h, 32, s, n);\n"
                  "psa_sign_hash(key, PSA_ALG_DETERMINISTIC_ECDSA(PSA_ALG_SHA_384), h, 48, s, size, &n);\n"
                  "psa_sign_message(ctx->key, PSA_ALG_RSA_PSS_ANY_SALT(PSA_ALG_SHA_256), m, len, s, size, &n);\n"
                  "psa_verify_hash(key, PSA_ALG_RSA_PKCS1V15_SIGN_RAW, h, 32, s, n);\n"
                  "psa_verify_message(key, PSA_ALG_PURE_EDDSA, m, len, s, n);\n"
                  "psa_raw_key_agreement(PSA_ALG_ECDH, key, peer, plen, out, size, &olen);\n"
                  "psa_raw_key_agreement(PSA_ALG_FFDH, key, peer, plen, out, size, &olen);\n"
                  "psa_asymmetric_encrypt(key, PSA_ALG_RSA_OAEP(PSA_ALG_SHA_256), in, n, NULL, 0, out, size, &olen);\n")
        self.assertEqual(found(source), [("C-PSA-SIGN", 1, "ECDSA") + SIG, ("C-PSA-SIGN", 2, "ECDSA") + SIG,
                                         ("C-PSA-SIGN", 3, "RSA") + SIG, ("C-PSA-SIGN", 4, "RSA") + SIG,
                                         ("C-PSA-SIGN", 5, "EdDSA") + SIG, ("C-PSA-KEY-AGREEMENT", 6, "ECDH") + KEX,
                                         ("C-PSA-KEY-AGREEMENT", 7, "DH") + KEX, ("C-PSA-ENCRYPT", 8, "RSA") + PKE])

    def test_controls_variable_post_quantum_and_split_algorithms(self):
        source = ("psa_verify_hash(key, alg, h, 32, s, n);\n"
                  "psa_sign_message(key, PSA_ALG_ML_DSA, m, len, s, size, &n);\n"
                  "psa_sign_hash(key,\n              PSA_ALG_ECDSA(PSA_ALG_SHA_256), h, 32, s, size, &n);\n"
                  "psa_set_key_algorithm(&attr, PSA_ALG_ECDSA(PSA_ALG_SHA_256));\n"
                  "psa_raw_key_agreement(alg, key, peer, plen, out, size, &olen);\n")
        self.assertEqual(found(source), [])


class WolfCrypt(unittest.TestCase):
    def test_verify_decrypt_and_message_operations(self):
        source = ("wc_ecc_verify_hash(sig, n, h, 32, &ok, key);\nwc_ecc_sign_hash_ex(h, 32, &rng, key, &r, &s);\n"
                  "wc_RsaSSL_Verify(sig, n, out, size, key);\nwc_RsaPSS_VerifyInline(sig, n, &out, md, mgf, key);\n"
                  "wc_RsaPrivateDecrypt(in, n, out, size, key);\nwc_ed25519_verify_msg(sig, n, m, len, &ok, key);\n"
                  "wc_curve25519_shared_secret(&priv, &pub, out, &olen);\n"
                  "wc_DhAgree(&dh, out, &olen, priv, n, pub, m);\n")
        self.assertEqual(found(source), [("C-WOLFSSL", 1, "ECDSA") + SIG, ("C-WOLFSSL", 2, "ECDSA") + SIG,
                                         ("C-WOLFSSL", 3, "RSA") + SIG, ("C-WOLFSSL", 4, "RSA") + SIG,
                                         ("C-WOLFSSL", 5, "RSA") + PKE, ("C-WOLFSSL", 6, "EdDSA") + SIG,
                                         ("C-WOLFSSL", 7, "X25519") + KEX, ("C-WOLFSSL", 8, "DH") + KEX])

    def test_controls_set_up_and_clean_up(self):
        source = ("wc_ecc_init(&key);\nwc_ecc_free(&key);\nwc_InitRsaKey(&rsa, NULL);\nwc_FreeRsaKey(&rsa);\n"
                  "wc_ecc_import_x963(buf, n, &key);\nwc_RsaPublicKeyDecode(der, &idx, &rsa, n);\n")
        self.assertEqual(found(source), [])


class McubootSignature(unittest.TestCase):
    def signature(self, text, path="boot/prj.conf"):
        return [(f.rule_id, f.line, f.algorithm, f.key_size, f.curve, f.function, f.remediation)
                for f in scan_config(text, path)]

    def test_signature_types(self):
        cases = (
            ("CONFIG_BOOT_SIGNATURE_TYPE_RSA=y\nCONFIG_BOOT_SIGNATURE_TYPE_RSA_LEN=3072\n", ("RSA", 3072, None)),
            ("CONFIG_BOOT_UPGRADE_ONLY=y\nCONFIG_BOOT_SIGNATURE_TYPE_RSA=y\n", ("RSA", None, None)),
            ("CONFIG_BOOT_SIGNATURE_TYPE_ECDSA_P256=y\n", ("ECDSA", None, "P-256")),
            ("CONFIG_BOOT_SIGNATURE_TYPE_ED25519=y\n", ("EdDSA", None, None)),
        )
        for text, (algorithm, size, curve) in cases:
            with self.subTest(text=text):
                line = text.splitlines().index(next(l for l in text.splitlines() if "=y" in l and "TYPE" in l)) + 1
                self.assertEqual(self.signature(text), [("CFG-MCUBOOT-SIGNATURE", line, algorithm, size, curve,
                                                         "firmware-signing", "firmware-signing")])

    def test_sysbuild_names_and_status(self):
        found_ = scan_config("SB_CONFIG_BOOT_SIGNATURE_TYPE_ECDSA_P256=y\n", "sysbuild.conf")
        self.assertEqual([(f.rule_id, f.algorithm, f.status) for f in found_],
                         [("CFG-MCUBOOT-SIGNATURE", "ECDSA", QUANTUM_VULNERABLE)])

    def test_controls_disabled_unset_none_and_length_alone(self):
        text = ("# CONFIG_BOOT_SIGNATURE_TYPE_RSA is not set\nCONFIG_BOOT_SIGNATURE_TYPE_RSA=n\n"
                "CONFIG_BOOT_SIGNATURE_TYPE_NONE=y\nCONFIG_BOOT_SIGNATURE_TYPE_RSA_LEN=2048\n"
                "CONFIG_BOOT_SIGNATURE_KEY_FILE=\"root-rsa-2048.pem\"\n")
        self.assertEqual(self.signature(text), [])


class SymmetricAssetRows(unittest.TestCase):
    def rows(self, crypto, atype="application"):
        return asset_findings([{"name": "a", "type": atype, "crypto": crypto, "upgradeability": "software"}])

    def test_ciphers_and_hashes_get_the_code_status(self):
        found_ = self.rows("AES-128-GCM; AES-256; ChaCha20-Poly1305; SHA-384; SHA-256")
        self.assertEqual([(f.algorithm, f.status, f.primitive, f.function) for f in found_], [
            ("AES-128", WEAK_SYMMETRIC, "symmetric", "data-at-rest"), ("AES-256", PQ_SAFE, "symmetric", "data-at-rest"),
            ("CHACHA20-POLY1305", WEAK_SYMMETRIC, "symmetric", "data-at-rest"),
            ("SHA-384", PQ_SAFE, "hash", "integrity"), ("SHA-256", WEAK_SYMMETRIC, "hash", "integrity")])
        self.assertEqual(found_[1].remediation, "none")

    def test_controls_public_key_and_undocumented_rows(self):
        found_ = self.rows("RSA-2048 signature; ECDH; Vendor proprietary", atype="firmware")
        self.assertEqual([(f.algorithm, f.status, f.primitive, f.function) for f in found_], [
            ("RSA", QUANTUM_VULNERABLE, "signature", "firmware-signing"),
            ("ECDH", QUANTUM_VULNERABLE, "key-agreement", "firmware-signing"),
            ("Vendor proprietary", UNKNOWN, "signature", "firmware-signing")])
        self.assertEqual([f.algorithm for f in self.rows("SHA-1; 3DES")], ["SHA-1", "3DES"])


if __name__ == "__main__":
    unittest.main()
