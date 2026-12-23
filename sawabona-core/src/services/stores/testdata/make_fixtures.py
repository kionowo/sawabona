"""Rebuild the Apple-shaped test fixtures: a root, a chain and a signed transaction.

The first version of these files was made once with OpenSSL and the private
keys were thrown away, so nothing could be changed in the payload without
rewriting the whole chain by hand. This script is that chain, written down.

    python3 make_fixtures.py

It writes, in this directory:

  test_root.der.b64      the root the tests trust
  other_root.der.b64     a root they do not — same shape, different key
  signed_transaction.jws root -> intermediate -> leaf, signing one transaction

The certificates run to 2099 so a fixture does not expire and turn a working
build red for a reason nobody will look for.
"""

from __future__ import annotations

import base64
import datetime as dt
import json
import pathlib

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import NameOID, ObjectIdentifier, ExtendedKeyUsageOID

HERE = pathlib.Path(__file__).resolve().parent
NOT_BEFORE = dt.datetime(2020, 1, 1, tzinfo=dt.timezone.utc)
NOT_AFTER = dt.datetime(2099, 1, 1, tzinfo=dt.timezone.utc)

# The payload the engine reads. `bundleId` is the field that says the receipt
# was bought in OUR app: without it a chain proves only that Apple signed
# something, for somebody.
TRANSACTION = {
    "bundleId": "com.acme.app",
    "productId": "com.acme.premium.monthly",
    "originalTransactionId": "2000000900000001",
    "transactionId": "2000000900000002",
    "purchaseDate": 1760000000000,
    "signedDate": 1760000000000,
    "expiresDate": 1893456000000,
    "environment": "Production",
}


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _cert(subject_cn, subject_key, issuer_cn, issuer_key, *, ca: bool,
          path_length=None, policy=None, wrong_purpose=False, unknown_critical=False) -> x509.Certificate:
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(subject_cn))
        .issuer_name(_name(issuer_cn))
        .public_key(subject_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOT_BEFORE)
        .not_valid_after(NOT_AFTER)
        .add_extension(x509.BasicConstraints(ca=ca, path_length=path_length), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=not ca, content_commitment=False,
            key_encipherment=False, data_encipherment=False, key_agreement=False,
            key_cert_sign=ca, crl_sign=ca, encipher_only=False, decipher_only=False),critical=True)
    )
    if policy:
        builder = builder.add_extension(x509.UnrecognizedExtension(ObjectIdentifier(policy),b"\x05\x00"),critical=False)
    if not ca:
        builder = builder.add_extension(x509.ExtendedKeyUsage([
            ExtendedKeyUsageOID.SERVER_AUTH if wrong_purpose else ExtendedKeyUsageOID.CODE_SIGNING
        ]),critical=False)
    if unknown_critical:
        builder=builder.add_extension(x509.UnrecognizedExtension(ObjectIdentifier("1.2.3.4.5"),b"\x05\x00"),critical=True)
    return builder.sign(issuer_key, hashes.SHA256())


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def main() -> None:
    root_key = ec.generate_private_key(ec.SECP256R1())
    inter_key = ec.generate_private_key(ec.SECP256R1())
    leaf_key = ec.generate_private_key(ec.SECP256R1())

    root = _cert("Test Root CA", root_key, "Test Root CA", root_key, ca=True,path_length=1)
    inter = _cert("Test Intermediate", inter_key, "Test Root CA", root_key, ca=True,path_length=0,policy="1.2.840.113635.100.6.2.1")
    leaf = _cert("Test Leaf", leaf_key, "Test Intermediate", inter_key, ca=False,policy="1.2.840.113635.100.6.11.1")

    other_key = ec.generate_private_key(ec.SECP256R1())
    other = _cert("Other Root CA", other_key, "Other Root CA", other_key, ca=True)

    der = serialization.Encoding.DER
    (HERE / "test_root.der.b64").write_text(_b64(root.public_bytes(der)) + "\n")
    (HERE / "other_root.der.b64").write_text(_b64(other.public_bytes(der)) + "\n")

    # Leaf first, root last — the order the verifier walks.
    header = {
        "alg": "ES256",
        "x5c": [_b64(c.public_bytes(der)) for c in (leaf, inter, root)],
    }
    signing_input = f"{_b64url(json.dumps(header).encode())}.{_b64url(json.dumps(TRANSACTION).encode())}"
    der_sig = leaf_key.sign(signing_input.encode(), ec.ECDSA(hashes.SHA256()))
    # JWS wants the fixed 64-byte R||S form, not the ASN.1 one OpenSSL emits.
    r, s = decode_dss_signature(der_sig)
    raw = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    (HERE / "signed_transaction.jws").write_text(f"{signing_input}.{_b64url(raw)}\n")
    def write_case(name, chain):
        header={"alg":"ES256","x5c":[_b64(c.public_bytes(der)) for c in chain]}
        message=f"{_b64url(json.dumps(header).encode())}.{_b64url(json.dumps(TRANSACTION).encode())}"
        r,s=decode_dss_signature(leaf_key.sign(message.encode(),ec.ECDSA(hashes.SHA256())))
        (HERE / name).write_text(f"{message}.{_b64url(r.to_bytes(32,'big')+s.to_bytes(32,'big'))}\n")
    non_ca=_cert("Test Intermediate",inter_key,"Test Root CA",root_key,ca=False,policy="1.2.840.113635.100.6.2.1")
    write_case("non_ca_intermediate.jws",(leaf,non_ca,root))
    wrong=_cert("Test Leaf",leaf_key,"Test Intermediate",inter_key,ca=False,policy="1.2.840.113635.100.6.11.1",wrong_purpose=True)
    write_case("wrong_leaf_purpose.jws",(wrong,inter,root))
    absent=_cert("Test Leaf",leaf_key,"Test Intermediate",inter_key,ca=False)
    write_case("missing_apple_policy.jws",(absent,inter,root))
    unknown=_cert("Test Leaf",leaf_key,"Test Intermediate",inter_key,ca=False,policy="1.2.840.113635.100.6.11.1",unknown_critical=True)
    write_case("unknown_critical.jws",(unknown,inter,root))
    short_root=_cert("Test Root CA",root_key,"Test Root CA",root_key,ca=True,path_length=0)
    (HERE / "path_length_root.der.b64").write_text(_b64(short_root.public_bytes(der))+"\n")
    write_case("exceeded_path_length.jws",(leaf,inter,short_root))
    print("wrote conforming and negative certificate fixtures")


if __name__ == "__main__":
    main()
