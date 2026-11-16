# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Generate synthetic, independently signed portable X.509 interoperability vectors.

Requires Python cryptography 50 with deterministic ECDSA support. The fixed
scalars are public test material, never deployment keys. Only public DER is
written. Each certificate has low-S and high-S twins over identical TBS bytes.
"""

from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.x509.oid import NameOID

CURVES = (
    ("p256", ec.SECP256R1, int("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)),
    ("p384", ec.SECP384R1, int("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973", 16)),
    ("p521", ec.SECP521R1, int("1fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409", 16)),
)
HASHES = (("sha256", hashes.SHA256, 2), ("sha384", hashes.SHA384, 3), ("sha512", hashes.SHA512, 4))


def tlv(tag: int, content: bytes) -> bytes:
    length = len(content)
    if length < 128:
        encoded_length = bytes([length])
    else:
        size = (length.bit_length() + 7) // 8
        encoded_length = bytes([128 | size]) + length.to_bytes(size, "big")
    return bytes([tag]) + encoded_length + content


def certificate(subject_key, issuer_key, issuer, subject, serial, is_ca, digest):
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(subject_key.public_key())
        .serial_number(serial)
        .not_valid_before(datetime(2027, 1, 1, tzinfo=timezone.utc))
        .not_valid_after(datetime(2037, 1, 1, tzinfo=timezone.utc))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=1 if is_ca else None), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=is_ca,
            crl_sign=is_ca, encipher_only=False, decipher_only=False,
        ), critical=True)
        .sign(issuer_key, digest, ecdsa_deterministic=True)
    )


def twins(cert, issuer_key, digest, oid_suffix, order):
    r, s = utils.decode_dss_signature(cert.signature)
    low = min(s, order - s)
    outputs = []
    algorithm = tlv(0x30, bytes.fromhex("06082a8648ce3d0403") + bytes([oid_suffix]))
    for scalar in (low, order - low):
        signature = utils.encode_dss_signature(r, scalar)
        issuer_key.public_key().verify(signature, cert.tbs_certificate_bytes, ec.ECDSA(digest))
        der = tlv(0x30, cert.tbs_certificate_bytes + algorithm + tlv(3, b"\x00" + signature))
        parsed = x509.load_der_x509_certificate(der)
        assert parsed.tbs_certificate_bytes == cert.tbs_certificate_bytes
        assert parsed.public_bytes(serialization.Encoding.DER) == der
        outputs.append(der)
    return outputs


def main():
    destination = Path(__file__).resolve().parents[1] / "fixtures" / "ecdsa" / "matrix"
    destination.mkdir(parents=True, exist_ok=True)
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Cross Hash IACA")])
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Cross Hash Document Signer")])
    child_key = ec.derive_private_key(3, ec.SECP256R1())
    for curve_name, curve, order in CURVES:
        for index, (hash_name, hash_type, oid_suffix) in enumerate(HASHES):
            key = ec.derive_private_key(7 + index, curve())
            digest = hash_type()
            root = certificate(key, key, issuer, issuer, 1 + index, True, digest)
            child = certificate(child_key, key, issuer, subject, 101 + index, False, digest)
            for role, cert in (("iaca", root), ("signer", child)):
                for form, der in zip(("low", "high"), twins(cert, key, digest, oid_suffix, order), strict=True):
                    (destination / f"{curve_name}-{hash_name}-{role}-{form}.der").write_bytes(der)


if __name__ == "__main__":
    main()
