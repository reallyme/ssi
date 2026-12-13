# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Public synthetic test certificates; requires Python cryptography 50.

The fixed scalars are public test material. No private-key files are written.
The independently signed leaf certificates are not deployment trust anchors.
"""
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa
from cryptography.x509.oid import NameOID


def certificate(subject_key, issuer_key, issuer, subject, serial, is_ca):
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
        .sign(issuer_key, hashes.SHA512(), ecdsa_deterministic=True)
    )


def main():
    destination = Path(__file__).resolve().parents[1] / "fixtures" / "issuer_suites"
    destination.mkdir(parents=True, exist_ok=True)
    root_key = ec.derive_private_key(11, ec.SECP521R1())
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Synthetic Issuer Suite IACA")])
    root = certificate(root_key, root_key, issuer, issuer, 1, True)
    (destination / "iaca.der").write_bytes(root.public_bytes(serialization.Encoding.DER))
    for name, curve, scalar in (("p256", ec.SECP256R1, 3), ("p384", ec.SECP384R1, 5), ("p521", ec.SECP521R1, 7)):
        key = ec.derive_private_key(scalar, curve())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Synthetic Document Signer")])
        leaf = certificate(key, root_key, issuer, subject, scalar, False)
        root_key.public_key().verify(leaf.signature, leaf.tbs_certificate_bytes, ec.ECDSA(hashes.SHA512()))
        (destination / f"{name}.der").write_bytes(leaf.public_bytes(serialization.Encoding.DER))
        alternate_key = ec.derive_private_key(scalar + 1, curve())
        alternate = certificate(alternate_key, root_key, issuer, subject, scalar + 100, False)
        (destination / f"{name}-alternate.der").write_bytes(alternate.public_bytes(serialization.Encoding.DER))
    # Use the same P-521 IACA to exercise mixed certificate-signature and leaf
    # key algorithms. The RFC 9964 suites are selected by the leaf public key.
    for name, key_type, seed in (
        ("ml-dsa-44", mldsa.MLDSA44PrivateKey, 44),
        ("ml-dsa-65", mldsa.MLDSA65PrivateKey, 65),
    ):
        key = key_type.from_seed_bytes(bytes([seed]) * 32)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Synthetic ML-DSA Document Signer")])
        leaf = certificate(key, root_key, issuer, subject, seed, False)
        root_key.public_key().verify(leaf.signature, leaf.tbs_certificate_bytes, ec.ECDSA(hashes.SHA512()))
        (destination / f"{name}.der").write_bytes(leaf.public_bytes(serialization.Encoding.DER))


if __name__ == "__main__":
    main()
