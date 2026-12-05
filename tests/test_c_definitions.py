"""C declaration names are not uses; calls in the same source must remain findings."""
import unittest

import helpers  # sets the engine import path

from pqcaudit.scanners.code import scan_code


def hits(source, path="src/crypto.c"):
    return [(f.rule_id, f.line) for f in scan_code(source, path, ["c"])]


class CFunctionDefinitions(unittest.TestCase):
    def test_tweak_definitions_and_actual_wallet_calls(self):
        source = (
            "int secp256k1_ec_seckey_tweak_add(const secp256k1_context *ctx, unsigned char *key,\n"
            "                                  const unsigned char *tweak) { return 1; }\n"
            "int secp256k1_ec_pubkey_tweak_add(const secp256k1_context *ctx, secp256k1_pubkey *pubkey,\n"
            "                                  const unsigned char *tweak)\n"
            "{ return 1; }\n"
            "bool derive() {\n"
            "    bool ok = secp256k1_ec_seckey_tweak_add(ctx, key, tweak);\n"
            "    if (!secp256k1_ec_pubkey_tweak_add(ctx, pubkey, tweak)) return false;\n"
            "    return secp256k1_ec_privkey_tweak_add(ctx, key, tweak);\n"
            "}\n"
        )
        self.assertEqual(hits(source), [("C-SECP256K1-TWEAK", n) for n in (7, 8, 9)])

    def test_declarations_in_source_and_headers(self):
        source = "RSA *RSA_new(void);\nint RSA_sign(int type);\nRSA *key = RSA_new();\n"
        for path in ("crypto.c", "crypto.cc", "crypto.cpp", "crypto.h", "crypto.hpp"):
            with self.subTest(path=path):
                self.assertEqual(hits(source, path), [("C-RSA", 3)])

    def test_split_return_types_and_pointer_return(self):
        source = (
            "static inline\nconst struct rsa_key *\nRSA_new(\n    void\n)\n{ return 0; }\n"
            "unsigned long int\nRSA_sign(int type) { return 0; }\n"
            "RSA *new_key(void) {\n    return\n        RSA_new();\n}\n"
        )
        self.assertEqual(hits(source), [("C-RSA", 11)])

    def test_export_macros_and_attributes(self):
        source = (
            "SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int\n"
            "secp256k1_ec_seckey_tweak_add(const secp256k1_context *ctx, unsigned char *key)\n"
            "    SECP256K1_ARG_NONNULL(1) __attribute__((visibility(\"default\")));\n"
            "__declspec(dllexport) RSA *RSA_new(void) { return 0; }\n"
            "extern __attribute__((visibility(\"default\"))) int RSA_sign(int type);\n"
            "API_ATTR(version, (1)) RSA *RSA_new(void);\n"
            "[[nodiscard]] RSA *RSA_new(void) noexcept { return 0; }\n"
            "RSA *key = RSA_new();\n"
        )
        self.assertEqual(hits(source, "src/crypto.cpp"), [("C-RSA", 8)])

    def test_inline_body_and_multiple_declarations_on_one_line(self):
        source = "int RSA_sign(int t) { return RSA_new() != 0; } RSA *RSA_new(void); RSA_new();\n"
        for path in ("crypto.c", "crypto.h"):
            with self.subTest(path=path):
                self.assertEqual(hits(source, path), [("C-RSA", 1), ("C-RSA", 1)])

    def test_declarations_only_hide_the_function_name(self):
        source = (
            "void consume(RSA *key = RSA_new()) {}\n"
            "int process(int n, unsigned char data[DH_compute_key(buf, pub, dh)]) { return n; }\n"
            "int RSA_sign(int t = RSA_new() != 0) { return 0; }\n"
        )
        self.assertEqual(hits(source, "src/crypto.cpp"), [("C-RSA", 1), ("C-DH", 2), ("C-RSA", 3)])

    def test_extern_initializers_and_bodies_keep_calls(self):
        source = (
            "extern RSA *key = RSA_new();\n"
            "extern int get_key(void) { return RSA_new() != 0; }\n"
            "extern \"C\" RSA *RSA_new(void);\n"
            "extern \"C\" { RSA *RSA_new(void); RSA *key = RSA_new(); }\n"
        )
        self.assertEqual(hits(source, "src/crypto.cpp"), [("C-RSA", 1), ("C-RSA", 2), ("C-RSA", 4)])

    def test_initializer_return_control_and_nested_calls_remain(self):
        sources = (
            "RSA *r = RSA_new();",
            "result = secp256k1_ec_seckey_tweak_add(ctx, key, tweak);",
            "return RSA_new();",
            "return\nRSA_new();",
            "co_return RSA_new();",
            "co_await RSA_new();",
            "co_yield RSA_new();",
            "__extension__ RSA_new();",
            "if (RSA_new()) { run(); }",
            "if (ok) RSA_new(); else RSA_new();",
            "while (RSA_new()) { run(); }",
            "CHECK(secp256k1_ec_seckey_tweak_add(ctx, key, tweak));",
            "use(RSA_new());",
            "ok ? RSA_new() : NULL;",
            "new Wrapper(RSA_new());",
            "auto p = ::RSA_new();",
            "auto p = openssl::RSA_new();",
        )
        for source in sources:
            with self.subTest(source=source):
                count = 2 if source.startswith("if (ok)") else 1
                self.assertEqual(len(hits(source, "src/calls.cpp")), count)

    def test_multiplication_and_return_macros_are_not_type_prefixes(self):
        source = (
            "#define RETURN return\n"
            "RSA *f(void) {\n"
            "    factor * RSA_sign(kind, digest, len, sig, &out, key);\n"
            "    factor * secp256k1_ec_seckey_tweak_add(ctx, key, tweak);\n"
            "    factor * RSA_new();\n"
            "    RETURN RSA_new();\n"
            "}\n"
        )
        for path in ("src/crypto.c", "include/crypto.h"):
            with self.subTest(path=path):
                self.assertEqual(hits(source, path), [("C-RSA", 3), ("C-SECP256K1-TWEAK", 4),
                                                       ("C-RSA", 5), ("C-RSA", 6)])
                self.assertEqual(hits("factor * RSA_new();", path), [("C-RSA", 1)])
        for prefix in ("factor *", "RETURN"):
            for cast in ("int(kind)", "int{kind}"):
                source = f"void f() {{ {prefix} RSA_sign({cast}, digest, len, sig, &out, key); }}\n"
                with self.subTest(prefix=prefix, cast=cast):
                    self.assertEqual(hits(source, "src/crypto.cpp"), [("C-RSA", 1)])

    def test_unknown_empty_prototypes_remain_conservative(self):
        # Without types in the parameter list, an unknown prefix may be a typedef or a value/macro.
        self.assertEqual(hits("OpaqueType *RSA_new();\n"), [("C-RSA", 1)])

    def test_preprocessor_macros_and_continuations_keep_calls(self):
        source = (
            "#define NEW_KEY() RSA_new()\n"
            "#define DEFINE_KEY() \\\n"
            "    int RSA_sign(int t) { return RSA_new() != 0; }\n"
            "#if defined(ENABLE_RSA)\n"
            "RSA *RSA_new(void) { return 0; }\n"
            "#endif\n"
            "RSA_new();\n"
        )
        self.assertEqual(hits(source), [("C-RSA", 1), ("C-RSA", 3), ("C-RSA", 3), ("C-RSA", 7)])

    def test_comments_and_strings_do_not_end_the_signature(self):
        source = (
            "int /* } ; ( */ RSA_sign(int type /* ) */) { return 0; }\n"
            "__attribute__((annotate(\"} ; )\"))) RSA *RSA_new(void);\n"
            "int f(void) { const char *s = \"; { }\"; return RSA_new() != 0; }\n"
        )
        self.assertEqual(hits(source), [("C-RSA", 3)])

    def test_line_endings_preserve_locations(self):
        for newline in ("\n", "\r\n", "\r"):
            source = newline.join(("#include <openssl/rsa.h>", "RSA *", "RSA_new(void) { return 0; }",
                                   "#define NEW_KEY() RSA_new()", "RSA_new();", ""))
            with self.subTest(newline=repr(newline)):
                self.assertEqual(hits(source), [("C-RSA", 4), ("C-RSA", 5)])

    def test_incomplete_source_declarations_remain_conservative(self):
        source = "int RSA_sign(int type,\nvoid use(void) { RSA_new(); }\n"
        self.assertEqual(hits(source), [("C-RSA", 1), ("C-RSA", 2)])
        self.assertEqual(hits(source, "include/crypto.h"), [("C-RSA", 2)])

    def test_non_call_crypto_configuration_is_unchanged(self):
        source = "const int curve = NID_X9_62_prime256v1;\nint type = EVP_PKEY_RSA;\n"
        self.assertEqual(hits(source), [("C-EC-NID", 1), ("C-EVP-RSA", 2)])

    def test_several_api_families_use_the_same_declaration_filter(self):
        source = (
            "#include <sodium.h>\n"
            "int crypto_sign_ed25519(unsigned char *out) { return 0; }\n"
            "int mbedtls_ecdsa_write_signature(void *ctx) { return 0; }\n"
            "int wc_ecc_shared_secret(void *ctx) { return 0; }\n"
            "crypto_sign_ed25519(out);\n"
            "mbedtls_ecdsa_write_signature(ctx);\n"
            "wc_ecc_shared_secret(ctx);\n"
        )
        self.assertEqual(hits(source), [("C-SODIUM-SIGN", 5), ("C-MBEDTLS", 6), ("C-WOLFSSL", 7)])

    def test_ec_setup_inference_uses_calls_not_definition_names(self):
        setup = "EC_KEY *key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);\n"
        derive = "ECDH_compute_key(buf, len, pub, key, NULL);\n"
        cases = (
            ("int ECDH_compute_key(void *buf) { return 0; }\n" + setup, "ECDSA"),
            ("// ECDH_compute_key(buf, len, pub, key, NULL);\n" + setup, "ECDSA"),
            ("int ECDSA_sign(int type) { return 0; }\n" + setup + derive, "ECDH"),
            ("int EVP_PKEY_sign(void *ctx) { return 0; }\n" + setup + derive, "ECDH"),
            (setup + derive + "ECDSA_sign(type, digest, len, sig, &siglen, key);\n", "ECDSA"),
        )
        for source, algorithm in cases:
            with self.subTest(source=source):
                found = [f for f in scan_code(source, "src/ec.c", ["c"]) if f.rule_id in ("C-EC", "C-EC-NID")]
                self.assertTrue(found)
                self.assertEqual({f.algorithm for f in found}, {algorithm})


if __name__ == "__main__":
    unittest.main()
