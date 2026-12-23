#ifndef SAWABONA_PROOF_H
#define SAWABONA_PROOF_H

#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>

/**
 * Success.
 */
#define SAWABONA_OK 0

/**
 * A required pointer argument was NULL.
 */
#define SAWABONA_ERR_NULL_ARG 1

/**
 * A string argument was not valid UTF-8.
 */
#define SAWABONA_ERR_UTF8 2

/**
 * Input rejected by the protocol (unsupported version, bad JSON, unknown
 * target set, figure index out of bounds).
 */
#define SAWABONA_ERR_PROTOCOL 3

/**
 * Cryptographic / geometry computation failed.
 */
#define SAWABONA_ERR_COMPUTE 4

/**
 * The only proof protocol version this ABI implements.
 */
#define SAWABONA_PROOF_VERSION 1

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

/**
 * Free a string returned by this library. NULL is ignored.
 *
 * # Safety
 * `s` must be NULL or a pointer previously returned by one of this library's
 * `out_*` parameters and not yet freed.
 */
void sawabona_string_free(char *s);

/**
 * SHA-256 → lowercase hex, via the kernel primitive (so native SDKs derive the
 * device hash through the same function as everything else).
 *
 * Writes the hex string to `*out_hex` on success. Caller frees it.
 *
 * # Safety
 * `data` must point to `len` readable bytes (may be NULL iff `len == 0`).
 * `out_hex` and `out_err` must be valid, writable pointers.
 */
int sawabona_sha256_hex(const uint8_t *data, uintptr_t len, char **out_hex, char **out_err);

/**
 * HMAC-SHA256 → lowercase hex, via the kernel primitive. Native SDKs without a
 * stdlib HMAC (C / C++ / Ada) use this to seal their offline token cache with
 * the same construction as the other SDKs. `key`/`data` may be NULL iff their
 * length is 0. Writes the 64-char hex digest to `*out_hex` (caller frees).
 *
 * # Safety
 * `key` must point to `key_len` readable bytes (NULL iff `key_len == 0`);
 * likewise `data`/`data_len`. `out_hex`/`out_err` must be valid, writable.
 */
int sawabona_hmac_sha256(const uint8_t *key,
                         uintptr_t key_len,
                         const uint8_t *data,
                         uintptr_t data_len,
                         char **out_hex,
                         char **out_err);

/**
 * The proof protocol version this ABI implements.
 */
uint8_t sawabona_proof_version(void);

/**
 * The ABI generation this library implements.
 *
 * Bumped whenever a function's parameter list changes, alongside the `_vN`
 * suffix on the affected symbol. A binding may assert it at load time to
 * report a mismatch in its own words; it is not what prevents the mismatch —
 * the suffix is, because an unresolved symbol stops the program before it
 * runs.
 */
uint32_t sawabona_abi_version(void);

/**
 * Compute the geometric proof for a challenge — the single canonical protocol,
 * driven through the kernel exactly as the PyO3 / wasm bindings do.
 *
 * `ops_json` is the JSON array of `{op_type, params}` operations as returned by
 * the challenge endpoint. On success `*out_proof` receives the base64 proof and
 * `*out_gpv_proof` the base64 GPV second factor (or NULL when `require_gpv` is
 * 0). See the module contract for ownership.
 *
 * # Safety
 * All `*const c_char` args must be NULL or valid NUL-terminated strings. The
 * three `out_*` pointers must be valid, writable `*mut *mut c_char`.
 *
 * There is NO `target_set` parameter and the `_v2` suffix says so. The figure
 * family is derived from the bootstrap secret inside the kernel, on both
 * sides; nothing announces it. When that argument was removed it was number 7
 * of 11, so every argument after it shifted, and a caller built against the
 * old header wrote a pointer to address 0 or 1. The suffix makes that a link
 * error instead.
 */
int sawabona_compute_proof_v2(const char *license_key,
                              const char *device_hash,
                              const char *challenge_id,
                              uint64_t seed,
                              const char *ops_json,
                              uint8_t proof_version,
                              int require_gpv,
                              char **out_proof,
                              char **out_gpv_proof,
                              char **out_err);

#ifdef __cplusplus
}  // extern "C"
#endif  // __cplusplus

#endif  /* SAWABONA_PROOF_H */
