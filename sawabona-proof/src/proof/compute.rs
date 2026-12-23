//! Geometric proof computation using HMAC-SHA256

use crate::proof::invariants::GeometricProofVector;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// Compute a geometric proof using HMAC-SHA256 over the canonical GPV bytes.
///
/// Combines the Geometric Proof Vector with the challenge id to produce a
/// deterministic proof that can be verified by the server. The GPV is
/// serialized via [`GeometricProofVector::to_bytes`], which quantizes each field
/// to the canonical 6-decimal quantum so client and server stay bit-identical
/// across platforms despite the secret-derived floating-point geometry.
///
/// # Arguments
///
/// * `gpv` - Geometric Proof Vector (12 floats)
/// * `challenge_id` - Unique challenge identifier
/// * `client_secret` - Derived proof key (descriptor-bound, see `derive_proof_key`)
///
/// # Returns
///
/// 32-byte HMAC-SHA256 proof
pub fn compute_proof(
    gpv: &GeometricProofVector,
    challenge_id: &str,
    client_secret: &[u8],
) -> Result<Vec<u8>, String> {
    // Convert GPV to canonical quantized bytes.
    let gpv_bytes = gpv.to_bytes();

    // Create message: challenge_id || gpv_bytes
    let mut message = challenge_id.as_bytes().to_vec();
    message.extend_from_slice(&gpv_bytes);

    // Compute HMAC-SHA256
    let mut mac = HmacSha256::new_from_slice(client_secret)
        .map_err(|e| format!("Invalid HMAC key: {}", e))?;
    mac.update(&message);

    Ok(mac.finalize().into_bytes().to_vec())
}

/// Verify a geometric proof.
///
/// Recomputes the proof via [`compute_proof`] and compares it with the provided
/// proof using constant-time comparison to prevent timing attacks.
///
/// # Arguments
///
/// * `gpv` - Geometric Proof Vector
/// * `challenge_id` - Challenge identifier
/// * `client_secret` - Proof key
/// * `proof` - Proof to verify
///
/// # Returns
///
/// true if proof is valid, false otherwise
pub fn verify_proof(
    gpv: &GeometricProofVector,
    challenge_id: &str,
    client_secret: &[u8],
    proof: &[u8],
) -> Result<bool, String> {
    let computed_proof = compute_proof(gpv, challenge_id, client_secret)?;

    // Constant-time comparison
    Ok(constant_time_compare(&computed_proof, proof))
}

/// Constant-time comparison to prevent timing attacks
fn constant_time_compare(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }

    let mut result = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        result |= x ^ y;
    }

    result == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compute_proof() {
        let gpv = GeometricProofVector {
            center_x: 1.0,
            center_y: 2.0,
            perimeter: 3.0,
            area: 4.0,
            angle_bin_0: 0.1,
            angle_bin_1: 0.2,
            angle_bin_2: 0.3,
            angle_bin_3: 0.4,
            angle_bin_4: 0.5,
            angle_bin_5: 0.6,
            stroke_parity: 1.0,
            segment_count_norm: 2.0,
        };

        let challenge_id = "test_challenge_123";
        let client_secret = b"test_secret_key_32_bytes_long!!";

        let proof = compute_proof(&gpv, challenge_id, client_secret);
        assert!(proof.is_ok());
        let proof_bytes = proof.unwrap();
        assert_eq!(proof_bytes.len(), 32); // SHA256 produces 32 bytes
    }

    #[test]
    fn test_verify_proof_valid() {
        let gpv = GeometricProofVector {
            center_x: 1.0,
            center_y: 2.0,
            perimeter: 3.0,
            area: 4.0,
            angle_bin_0: 0.1,
            angle_bin_1: 0.2,
            angle_bin_2: 0.3,
            angle_bin_3: 0.4,
            angle_bin_4: 0.5,
            angle_bin_5: 0.6,
            stroke_parity: 1.0,
            segment_count_norm: 2.0,
        };

        let challenge_id = "test_challenge_123";
        let client_secret = b"test_secret_key_32_bytes_long!!";

        let proof = compute_proof(&gpv, challenge_id, client_secret).unwrap();
        let is_valid = verify_proof(&gpv, challenge_id, client_secret, &proof).unwrap();
        assert!(is_valid);
    }

    #[test]
    fn test_verify_proof_invalid() {
        let gpv = GeometricProofVector {
            center_x: 1.0,
            center_y: 2.0,
            perimeter: 3.0,
            area: 4.0,
            angle_bin_0: 0.1,
            angle_bin_1: 0.2,
            angle_bin_2: 0.3,
            angle_bin_3: 0.4,
            angle_bin_4: 0.5,
            angle_bin_5: 0.6,
            stroke_parity: 1.0,
            segment_count_norm: 2.0,
        };

        let challenge_id = "test_challenge_123";
        let client_secret = b"test_secret_key_32_bytes_long!!";

        let mut proof = compute_proof(&gpv, challenge_id, client_secret).unwrap();
        proof[0] ^= 0xFF; // Flip bits in first byte

        let is_valid = verify_proof(&gpv, challenge_id, client_secret, &proof).unwrap();
        assert!(!is_valid);
    }

    #[test]
    fn test_constant_time_compare() {
        let a = b"test";
        let b = b"test";
        assert!(constant_time_compare(a, b));

        let c = b"fail";
        assert!(!constant_time_compare(a, c));

        let d = b"test_longer";
        assert!(!constant_time_compare(a, d));
    }
}
