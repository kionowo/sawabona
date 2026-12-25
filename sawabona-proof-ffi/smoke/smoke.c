/*
 * Release smoke test for the prebuilt sawabona-proof-ffi archives.
 *
 * Compiled against the archive's own include/ and linked once against the
 * static library and once against the shared one, on every target that can run
 * what it builds. It calls the exported functions and checks them against the
 * known-answer vectors tests/kat.rs pins (the same frozen inputs and golden GPV
 * proof as the Rust core, the Python SDK and the TypeScript SDK), so a library
 * that links but computes something else fails here rather than in an SDK.
 *
 * Plain C99, no dependency beyond the header: it builds with gcc, clang and
 * MSVC's cl alike.
 */
#include <stdio.h>
#include <string.h>

#include "sawabona_proof.h"

/* tests/kat.rs: EXPECTED_KAT_GPV_PROOF_HEX */
static const char *KAT_GPV_HEX =
    "433b67c2c12e1d10ec6851de975731af7b5dd74e525c2428257b0a9ef9ddad9e";
/* tests/kat.rs: sha256("abc") */
static const char *SHA256_ABC =
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

static int failures = 0;

static void check(int ok, const char *what) {
    printf("%s %s\n", ok ? "ok  " : "FAIL", what);
    if (!ok) failures++;
}

static int b64val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

/* Standard base64 -> lowercase hex. Returns 0 on malformed input. */
static int b64_to_hex(const char *in, char *hex, size_t hex_cap) {
    static const char digits[] = "0123456789abcdef";
    unsigned int acc = 0;
    int bits = 0;
    size_t n = 0;
    for (; *in && *in != '='; in++) {
        int v = b64val(*in);
        if (v < 0) return 0;
        acc = (acc << 6) | (unsigned int)v;
        bits += 6;
        if (bits >= 8) {
            unsigned int byte;
            bits -= 8;
            byte = (acc >> bits) & 0xffu;
            if (n + 3 > hex_cap) return 0;
            hex[n++] = digits[byte >> 4];
            hex[n++] = digits[byte & 0xf];
        }
    }
    hex[n] = '\0';
    return 1;
}

int main(void) {
    char *proof = NULL, *gpv = NULL, *err = NULL, *out = NULL;
    char gpv_hex[256] = {0};
    int rc;

    check(sawabona_abi_version() == 2, "sawabona_abi_version() == 2");
    check(sawabona_proof_version() == SAWABONA_PROOF_VERSION,
          "sawabona_proof_version() == SAWABONA_PROOF_VERSION");

    rc = sawabona_sha256_hex((const uint8_t *)"abc", 3, &out, &err);
    check(rc == SAWABONA_OK && out && strcmp(out, SHA256_ABC) == 0,
          "sawabona_sha256_hex(\"abc\") matches the known digest");
    sawabona_string_free(out);
    sawabona_string_free(err);
    out = NULL;
    err = NULL;

    rc = sawabona_compute_proof_v2("SAW-KAT-FIXED-KEY", "kat-device-hash",
                                   "chal_kat0000000001", 7654321ULL,
                                   "[{\"op_type\":\"rotate\",\"params\":{\"angle\":180}}]",
                                   1, 1, &proof, &gpv, &err);
    if (rc != SAWABONA_OK) {
        printf("compute failed: rc=%d err=%s\n", rc, err ? err : "(null)");
    }
    check(rc == SAWABONA_OK && proof && proof[0] != '\0',
          "sawabona_compute_proof_v2 returns a proof");
    check(gpv && b64_to_hex(gpv, gpv_hex, sizeof gpv_hex) &&
              strcmp(gpv_hex, KAT_GPV_HEX) == 0,
          "GPV proof matches the golden KAT vector");
    if (gpv) printf("     gpv = %s\n", gpv_hex);
    sawabona_string_free(proof);
    sawabona_string_free(gpv);
    sawabona_string_free(err);

    if (failures) {
        printf("%d check(s) failed\n", failures);
        return 1;
    }
    printf("all checks passed\n");
    return 0;
}
