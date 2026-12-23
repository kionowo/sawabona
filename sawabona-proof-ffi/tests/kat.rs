//! Known-answer test for the C ABI — the same frozen inputs and golden GPV proof
//! the Rust core, Python SDK and TypeScript SDK pin. If this passes, a native
//! SDK calling `sawabona_compute_proof_v2` over the C ABI is byte-identical to
//! every other implementation (because it is the same kernel code).
//!
//! Anchor: sawabona-core/tests/gpv_dual_proof_tests.rs,
//! sawabona-sdk-py/tests/test_crypto.py, sawabona-sdk-ts/test/crypto.test.ts.

use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::ptr;

use sawabona_proof_ffi::{
    sawabona_compute_proof_v2, sawabona_hmac_sha256, sawabona_proof_version, sawabona_sha256_hex,
    sawabona_string_free, SAWABONA_ERR_PROTOCOL, SAWABONA_OK,
};

const EXPECTED_KAT_GPV_PROOF_HEX: &str =
    "433b67c2c12e1d10ec6851de975731af7b5dd74e525c2428257b0a9ef9ddad9e";

unsafe fn take(ptr: *mut c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let s = CStr::from_ptr(ptr).to_str().unwrap().to_owned();
    sawabona_string_free(ptr);
    Some(s)
}

#[test]
fn kat_gpv_proof_matches_golden_vector() {
    // The vector is unchanged by the family becoming secret-derived, and that is
    // luck rather than design: these inputs happen to derive `geometric_forms`,
    // which is what the caller used to pass. One in three. If the derivation or
    // the family list ever changes, this vector moves, and it should.
    let license = CString::new("SAW-KAT-FIXED-KEY").unwrap();
    let device = CString::new("kat-device-hash").unwrap();
    let challenge = CString::new("chal_kat0000000001").unwrap();
    let ops = CString::new(r#"[{"op_type":"rotate","params":{"angle":180}}]"#).unwrap();

    let mut proof: *mut c_char = ptr::null_mut();
    let mut gpv: *mut c_char = ptr::null_mut();
    let mut err: *mut c_char = ptr::null_mut();

    let code = unsafe {
        sawabona_compute_proof_v2(
            license.as_ptr(),
            device.as_ptr(),
            challenge.as_ptr(),
            7_654_321,
            ops.as_ptr(),
            1,
            1, // require_gpv = 1
            &mut proof,
            &mut gpv,
            &mut err,
        )
    };

    let err_s = unsafe { take(err) };
    assert_eq!(code, SAWABONA_OK, "compute failed: {err_s:?}");

    let proof_b64 = unsafe { take(proof) }.expect("proof must be present");
    assert!(!proof_b64.is_empty());

    let gpv_b64 = unsafe { take(gpv) }.expect("gpv proof must be present when require_gpv=1");
    let gpv_bytes = base64_decode(&gpv_b64);
    assert_eq!(hex::encode(gpv_bytes), EXPECTED_KAT_GPV_PROOF_HEX);
}

#[test]
fn require_gpv_zero_yields_null_gpv() {
    let license = CString::new("SAW-KAT-FIXED-KEY").unwrap();
    let device = CString::new("kat-device-hash").unwrap();
    let challenge = CString::new("chal_kat0000000001").unwrap();
    let ops = CString::new(r#"[{"op_type":"rotate","params":{"angle":180}}]"#).unwrap();

    let mut proof: *mut c_char = ptr::null_mut();
    let mut gpv: *mut c_char = ptr::null_mut();
    let mut err: *mut c_char = ptr::null_mut();

    let code = unsafe {
        sawabona_compute_proof_v2(
            license.as_ptr(),
            device.as_ptr(),
            challenge.as_ptr(),
            7_654_321,
            ops.as_ptr(),
            1,
            0, // require_gpv = 0
            &mut proof,
            &mut gpv,
            &mut err,
        )
    };
    assert_eq!(code, SAWABONA_OK);
    assert!(unsafe { take(proof) }.is_some());
    assert!(gpv.is_null(), "gpv must be NULL when require_gpv=0");
    let _ = unsafe { take(err) };
}

#[test]
fn unsupported_version_errors_with_message() {
    let license = CString::new("k").unwrap();
    let device = CString::new("d").unwrap();
    let challenge = CString::new("c").unwrap();
    let ops = CString::new("[]").unwrap();

    let mut proof: *mut c_char = ptr::null_mut();
    let mut gpv: *mut c_char = ptr::null_mut();
    let mut err: *mut c_char = ptr::null_mut();

    let code = unsafe {
        sawabona_compute_proof_v2(
            license.as_ptr(),
            device.as_ptr(),
            challenge.as_ptr(),
            1,
            ops.as_ptr(),
            99,
            0,
            &mut proof,
            &mut gpv,
            &mut err,
        )
    };
    assert_eq!(code, SAWABONA_ERR_PROTOCOL);
    assert!(proof.is_null() && gpv.is_null());
    let msg = unsafe { take(err) }.expect("error message expected");
    assert!(msg.contains("unsupported proof protocol version"), "{msg}");
}

#[test]
fn sha256_hex_matches_known_digest() {
    let data = b"abc";
    let mut out: *mut c_char = ptr::null_mut();
    let mut err: *mut c_char = ptr::null_mut();
    let code = unsafe { sawabona_sha256_hex(data.as_ptr(), data.len(), &mut out, &mut err) };
    assert_eq!(code, SAWABONA_OK);
    let hex = unsafe { take(out) }.unwrap();
    assert_eq!(
        hex,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    let _ = unsafe { take(err) };
}

#[test]
fn hmac_sha256_matches_rfc4231_case1() {
    // RFC 4231 test case 1: key = 0x0b × 20, data = "Hi There".
    let key = [0x0bu8; 20];
    let data = b"Hi There";
    let mut out: *mut c_char = ptr::null_mut();
    let mut err: *mut c_char = ptr::null_mut();
    let code = unsafe {
        sawabona_hmac_sha256(
            key.as_ptr(),
            key.len(),
            data.as_ptr(),
            data.len(),
            &mut out,
            &mut err,
        )
    };
    assert_eq!(code, SAWABONA_OK);
    let hex = unsafe { take(out) }.unwrap();
    assert_eq!(
        hex,
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
    let _ = unsafe { take(err) };
}

#[test]
fn version_is_one() {
    assert_eq!(sawabona_proof_version(), 1);
}

// Minimal standard base64 decoder so the test has no extra dependency beyond the
// dev-dep `hex`.
fn base64_decode(s: &str) -> Vec<u8> {
    use base64::{engine::general_purpose, Engine};
    general_purpose::STANDARD.decode(s).expect("valid base64")
}
