//! Stable C ABI over the `sawabona-proof` kernel.
//!
//! The Rust / Python / TypeScript SDKs all bind the *same* `sawabona-proof`
//! crate (path-dep / PyO3 / wasm-bindgen), which is why their proofs are
//! byte-identical. Native languages without a Rust toolchain (Go via cgo, C#
//! via P/Invoke, Java via the FFM API or JNI, C, C++, Ada via `Interfaces.C`)
//! cannot path-dep a crate — so they bind *this* C ABI instead. It is a thin,
//! allocation-explicit shell around the kernel: no reimplementation, no second
//! algorithm, no drift. The same KAT golden vector the other SDKs pin is
//! asserted here too (`tests/kat.rs`).
//!
//! ## Contract
//! - All string inputs are NUL-terminated UTF-8.
//! - On success a function returns [`SAWABONA_OK`] and writes newly-allocated
//!   C strings to its `out_*` pointers. **The caller owns them and must release
//!   each with [`sawabona_string_free`].** `out_gpv_proof` is set to NULL when
//!   `require_gpv == 0`.
//! - On failure it returns a non-zero code, sets the value `out_*` pointers to
//!   NULL, and writes a human-readable message to `out_err` (also freed with
//!   [`sawabona_string_free`]).
//! - `require_gpv` is an `int` (0 / non-zero) rather than a Rust `bool`, so the
//!   ABI is trivially callable from cgo / P/Invoke / JNI.
//!
//! ## The suffix on `sawabona_compute_proof_v2` is load-bearing
//!
//! **Any change to that function's parameter list bumps the suffix.** C carries
//! no signature across a shared-library boundary: a caller compiled against an
//! older header links cleanly and then passes arguments into the wrong slots.
//!
//! That is not theory. On 2026-08-25 `target_set` was removed — argument 7 of
//! 11, not the last — so every argument after it shifted by one. A caller with
//! the old header passed `require_gpv` (an `int`, 0 or 1) where the callee
//! expected `out_proof` (a `char **`), and the callee wrote a pointer to
//! address 0 or 1. Six SDKs compiled, linked, and segfaulted on their first
//! call. Nothing in the build said a word.
//!
//! Renaming turns that into an unresolved symbol at link time — the loudest,
//! earliest failure available, and one no test has to be written to catch.
//! [`sawabona_abi_version`] exists beside it for a caller that wants to report
//! the generation it is talking to; it is a diagnostic, not the guard.

use std::collections::BTreeMap;
use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int};
use std::ptr;

use base64::{engine::general_purpose, Engine};
use serde::{Deserialize, Serialize};

use sawabona_proof::crypto::{derive_key, hmac_sha256, sha256_hex as kernel_sha256_hex};
use sawabona_proof::proof::{
    build_tile, compute_gpv, compute_proof as compute_gpv_proof, derive_figure_index,
    derive_geo_params, derive_proof_key, figure_descriptor,
};
use sawabona_proof::targets::resolve_collection;

// --- result codes ------------------------------------------------------------

/// Success.
pub const SAWABONA_OK: c_int = 0;
/// A required pointer argument was NULL.
pub const SAWABONA_ERR_NULL_ARG: c_int = 1;
/// A string argument was not valid UTF-8.
pub const SAWABONA_ERR_UTF8: c_int = 2;
/// Input rejected by the protocol (unsupported version, bad JSON, unknown
/// target set, figure index out of bounds).
pub const SAWABONA_ERR_PROTOCOL: c_int = 3;
/// Cryptographic / geometry computation failed.
pub const SAWABONA_ERR_COMPUTE: c_int = 4;

/// The only proof protocol version this ABI implements.
pub const SAWABONA_PROOF_VERSION: u8 = 1;

// --- shared op model (identical wire shape to the other SDKs) ----------------

/// Client-facing geometric operation (`{op_type, params}`). `BTreeMap` keeps the
/// serialized key order deterministic and byte-identical to the server.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct GeometricOp {
    op_type: String,
    params: BTreeMap<String, serde_json::Value>,
}

/// Convert a `GeometricOp` into the engine format (`{type, ...params}`) the tile
/// builder expects. Mirrors the server's `geometric_op_to_engine_op`.
fn op_to_engine_value(op: &GeometricOp) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    map.insert(
        "type".to_string(),
        serde_json::Value::String(op.op_type.clone()),
    );
    for (k, v) in &op.params {
        map.insert(k.clone(), v.clone());
    }
    serde_json::Value::Object(map)
}

// --- ffi marshaling helpers --------------------------------------------------

/// Borrow a `*const c_char` as `&str`, mapping the two failure modes to codes.
unsafe fn cstr<'a>(p: *const c_char) -> Result<&'a str, c_int> {
    if p.is_null() {
        return Err(SAWABONA_ERR_NULL_ARG);
    }
    CStr::from_ptr(p).to_str().map_err(|_| SAWABONA_ERR_UTF8)
}

/// Move a Rust `String` into a freshly-allocated C string owned by the caller.
/// Interior NULs are impossible here (all outputs are base64 / hex / messages).
fn into_c_string(s: String) -> *mut c_char {
    match CString::new(s) {
        Ok(c) => c.into_raw(),
        Err(_) => ptr::null_mut(),
    }
}

/// Write `msg` to `out_err` (when non-NULL) and return `code`.
fn fail(code: c_int, msg: impl Into<String>, out_err: *mut *mut c_char) -> c_int {
    if !out_err.is_null() {
        unsafe { *out_err = into_c_string(msg.into()) };
    }
    code
}

// --- public C ABI ------------------------------------------------------------

/// Free a string returned by this library. NULL is ignored.
///
/// # Safety
/// `s` must be NULL or a pointer previously returned by one of this library's
/// `out_*` parameters and not yet freed.
#[no_mangle]
pub unsafe extern "C" fn sawabona_string_free(s: *mut c_char) {
    if !s.is_null() {
        drop(CString::from_raw(s));
    }
}

/// SHA-256 → lowercase hex, via the kernel primitive (so native SDKs derive the
/// device hash through the same function as everything else).
///
/// Writes the hex string to `*out_hex` on success. Caller frees it.
///
/// # Safety
/// `data` must point to `len` readable bytes (may be NULL iff `len == 0`).
/// `out_hex` and `out_err` must be valid, writable pointers.
#[no_mangle]
pub unsafe extern "C" fn sawabona_sha256_hex(
    data: *const u8,
    len: usize,
    out_hex: *mut *mut c_char,
    out_err: *mut *mut c_char,
) -> c_int {
    if out_hex.is_null() {
        return SAWABONA_ERR_NULL_ARG;
    }
    *out_hex = ptr::null_mut();
    let bytes: &[u8] = if len == 0 {
        &[]
    } else if data.is_null() {
        return fail(SAWABONA_ERR_NULL_ARG, "data is NULL but len > 0", out_err);
    } else {
        std::slice::from_raw_parts(data, len)
    };
    *out_hex = into_c_string(kernel_sha256_hex(bytes));
    SAWABONA_OK
}

/// HMAC-SHA256 → lowercase hex, via the kernel primitive. Native SDKs without a
/// stdlib HMAC (C / C++ / Ada) use this to seal their offline token cache with
/// the same construction as the other SDKs. `key`/`data` may be NULL iff their
/// length is 0. Writes the 64-char hex digest to `*out_hex` (caller frees).
///
/// # Safety
/// `key` must point to `key_len` readable bytes (NULL iff `key_len == 0`);
/// likewise `data`/`data_len`. `out_hex`/`out_err` must be valid, writable.
#[no_mangle]
pub unsafe extern "C" fn sawabona_hmac_sha256(
    key: *const u8,
    key_len: usize,
    data: *const u8,
    data_len: usize,
    out_hex: *mut *mut c_char,
    out_err: *mut *mut c_char,
) -> c_int {
    if out_hex.is_null() {
        return SAWABONA_ERR_NULL_ARG;
    }
    *out_hex = ptr::null_mut();
    let key_bytes: &[u8] = if key_len == 0 {
        &[]
    } else if key.is_null() {
        return fail(
            SAWABONA_ERR_NULL_ARG,
            "key is NULL but key_len > 0",
            out_err,
        );
    } else {
        std::slice::from_raw_parts(key, key_len)
    };
    let data_bytes: &[u8] = if data_len == 0 {
        &[]
    } else if data.is_null() {
        return fail(
            SAWABONA_ERR_NULL_ARG,
            "data is NULL but data_len > 0",
            out_err,
        );
    } else {
        std::slice::from_raw_parts(data, data_len)
    };
    let mac = hmac_sha256(key_bytes, data_bytes);
    *out_hex = into_c_string(hex_encode(&mac));
    SAWABONA_OK
}

/// The proof protocol version this ABI implements.
#[no_mangle]
pub extern "C" fn sawabona_proof_version() -> u8 {
    SAWABONA_PROOF_VERSION
}

/// Lowercase-hex encode, no extra dependency.
fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

/// The ABI generation this library implements.
///
/// Bumped whenever a function's parameter list changes, alongside the `_vN`
/// suffix on the affected symbol. A binding may assert it at load time to
/// report a mismatch in its own words; it is not what prevents the mismatch —
/// the suffix is, because an unresolved symbol stops the program before it
/// runs.
#[no_mangle]
pub extern "C" fn sawabona_abi_version() -> u32 {
    2
}

/// Compute the geometric proof for a challenge — the single canonical protocol,
/// driven through the kernel exactly as the PyO3 / wasm bindings do.
///
/// `ops_json` is the JSON array of `{op_type, params}` operations as returned by
/// the challenge endpoint. On success `*out_proof` receives the base64 proof and
/// `*out_gpv_proof` the base64 GPV second factor (or NULL when `require_gpv` is
/// 0). See the module contract for ownership.
///
/// # Safety
/// All `*const c_char` args must be NULL or valid NUL-terminated strings. The
/// three `out_*` pointers must be valid, writable `*mut *mut c_char`.
///
/// There is NO `target_set` parameter and the `_v2` suffix says so. The figure
/// family is derived from the bootstrap secret inside the kernel, on both
/// sides; nothing announces it. When that argument was removed it was number 7
/// of 11, so every argument after it shifted, and a caller built against the
/// old header wrote a pointer to address 0 or 1. The suffix makes that a link
/// error instead.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn sawabona_compute_proof_v2(
    license_key: *const c_char,
    device_hash: *const c_char,
    challenge_id: *const c_char,
    seed: u64,
    ops_json: *const c_char,
    proof_version: u8,
    require_gpv: c_int,
    out_proof: *mut *mut c_char,
    out_gpv_proof: *mut *mut c_char,
    out_err: *mut *mut c_char,
) -> c_int {
    if out_proof.is_null() || out_gpv_proof.is_null() {
        return SAWABONA_ERR_NULL_ARG;
    }
    *out_proof = ptr::null_mut();
    *out_gpv_proof = ptr::null_mut();

    let license_key = match cstr(license_key) {
        Ok(s) => s,
        Err(c) => return fail(c, "license_key invalid", out_err),
    };
    let device_hash = match cstr(device_hash) {
        Ok(s) => s,
        Err(c) => return fail(c, "device_hash invalid", out_err),
    };
    let challenge_id = match cstr(challenge_id) {
        Ok(s) => s,
        Err(c) => return fail(c, "challenge_id invalid", out_err),
    };
    let ops_json = match cstr(ops_json) {
        Ok(s) => s,
        Err(c) => return fail(c, "ops_json invalid", out_err),
    };

    match compute_proof_inner(
        license_key,
        device_hash,
        challenge_id,
        seed,
        ops_json,
        proof_version,
        require_gpv != 0,
    ) {
        Ok((proof_b64, gpv)) => {
            *out_proof = into_c_string(proof_b64);
            if let Some(g) = gpv {
                *out_gpv_proof = into_c_string(g);
            }
            SAWABONA_OK
        }
        Err((code, msg)) => fail(code, msg, out_err),
    }
}

/// The pure-Rust orchestration. Mirrors the PyO3 / wasm bindings verbatim so the
/// proof is byte-identical; errors carry the matching FFI result code.
#[allow(clippy::too_many_arguments)]
fn compute_proof_inner(
    license_key: &str,
    device_hash: &str,
    challenge_id: &str,
    seed: u64,
    ops_json: &str,
    proof_version: u8,
    require_gpv: bool,
) -> Result<(String, Option<String>), (c_int, String)> {
    if proof_version != SAWABONA_PROOF_VERSION {
        return Err((
            SAWABONA_ERR_PROTOCOL,
            format!(
                "unsupported proof protocol version: {proof_version}. Please upgrade your client."
            ),
        ));
    }

    let ops: Vec<GeometricOp> = serde_json::from_str(ops_json)
        .map_err(|e| (SAWABONA_ERR_PROTOCOL, format!("invalid ops JSON: {e}")))?;

    // 1. Bootstrap secret — identical derivation to the server.
    let code_hash = kernel_sha256_hex(b"geometric_proof_core");
    let info = format!("{device_hash}:{code_hash}:{challenge_id}");
    let bootstrap = derive_key(license_key.as_bytes(), info.as_bytes(), 32)
        .map_err(|e| (SAWABONA_ERR_COMPUTE, format!("HKDF derivation failed: {e}")))?;

    // 2. Select the figure and fold its descriptor into the final proof key.
    // The family is derived from the bootstrap secret, not passed in. A caller
    // that named it would be repeating what the challenge used to announce, and
    // the point of deriving it is that nothing announces it.
    let target_set = sawabona_proof::proof::derive_target_set(&bootstrap, challenge_id);
    let collection = resolve_collection(target_set).ok_or_else(|| {
        (
            SAWABONA_ERR_PROTOCOL,
            format!("unknown target set: {target_set}"),
        )
    })?;
    let figure_index = derive_figure_index(&bootstrap, challenge_id, collection.count());
    let descriptor = figure_descriptor(collection.as_ref(), figure_index).ok_or_else(|| {
        (
            SAWABONA_ERR_PROTOCOL,
            format!("figure index {figure_index} out of bounds for target set {target_set}"),
        )
    })?;
    let proof_key = derive_proof_key(&bootstrap, challenge_id, &descriptor);

    // 3. HMAC proof under the descriptor-bound key.
    let mut proof_data: Vec<u8> = Vec::new();
    proof_data.extend_from_slice(&seed.to_le_bytes());
    proof_data.extend_from_slice(challenge_id.as_bytes());
    for op in &ops {
        let op_json = serde_json::to_string(op).map_err(|e| {
            (
                SAWABONA_ERR_COMPUTE,
                format!("op serialization failed: {e}"),
            )
        })?;
        let op_sig = hmac_sha256(&proof_key, op_json.as_bytes());
        proof_data.extend_from_slice(&op_sig);
    }
    let final_proof = hmac_sha256(&proof_key, &proof_data);
    let proof_b64 = general_purpose::STANDARD.encode(&final_proof);

    // 4. GPV second factor — only when the challenge requires it.
    let gpv_proof = if require_gpv {
        let engine_ops: Vec<serde_json::Value> = ops.iter().map(op_to_engine_value).collect();
        let geo_params = derive_geo_params(&proof_key, challenge_id);
        let tile = build_tile(
            seed,
            collection.as_ref(),
            &engine_ops,
            figure_index,
            &geo_params,
        )
        .map_err(|e| (SAWABONA_ERR_COMPUTE, format!("tile build failed: {e}")))?;
        let gpv = compute_gpv(&tile);
        let gpv_bytes = compute_gpv_proof(&gpv, challenge_id, &proof_key)
            .map_err(|e| (SAWABONA_ERR_COMPUTE, format!("GPV proof failed: {e}")))?;
        Some(general_purpose::STANDARD.encode(&gpv_bytes))
    } else {
        None
    };

    Ok((proof_b64, gpv_proof))
}
