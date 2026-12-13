#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Generate the signed QEAA test vector with OpenSSL 3.5+ and xmlsec1.

The validity windows are fixed. Each run creates fresh synthetic signing keys
and emits only the public certificates, CRLs, and signed documents.
Use --publication-sequence to include consecutive publications, a conflict,
and an alternate LOTL pointer signed by the same respective authorities.
Use --p256-sd-jwt with a separate output directory to include an ES256
SD-JWT VC signed by the listed QEAA leaf and its signed status publication.
"""

import argparse
import base64
from copy import deepcopy
import hashlib
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
from xml.etree import ElementTree as ET


FIXTURES = Path(__file__).resolve().parent / "fixtures"
SSI_ROOT = Path(__file__).resolve().parents[4]
NAMESPACES = {
    "tsl": "http://uri.etsi.org/02231/v2#",
    "at": "http://uri.etsi.org/02231/v2/additionaltypes#",
    "ds": "http://www.w3.org/2000/09/xmldsig#",
    "xades": "http://uri.etsi.org/01903/v1.3.2#",
}
CERTIFICATE_START = "20261001000000Z"
CERTIFICATE_END = "20311001000000Z"
# Both CRLs cover the trusted evaluation time 2027-01-15T08:00:00Z.
CRL_THIS_UPDATE = "20270114000000Z"
CRL_NEXT_UPDATE = "20270120000000Z"
LIST_ISSUED_AT = "2026-12-11T00:00:00Z"
LIST_NEXT_UPDATE = "2027-03-01T00:00:00Z"
QEAA_SERVICE_START = "2026-12-12T00:00:00Z"
SUCCESSOR_ISSUED_AT = "2026-12-13T00:00:00Z"

CA_CONFIG = """\
[ca]
default_ca = fixture

[fixture]
database = index.txt
new_certs_dir = issued
certificate = root.pem
private_key = root.key
serial = serial
crlnumber = crlnumber
default_md = sha256
policy = fixture_subject
crl_extensions = fixture_crl

[fixture_subject]
countryName = supplied
organizationName = supplied
commonName = supplied

[root]
basicConstraints = critical, CA:true, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash

[signer]
basicConstraints = critical, CA:false
keyUsage = critical, digitalSignature
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always

[tlso]
basicConstraints = critical, CA:false
keyUsage = critical, digitalSignature
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
extendedKeyUsage = 0.4.0.2231.3.0

[fixture_crl]
authorityKeyIdentifier = keyid:always
"""


def run(directory: Path, *command: str) -> bytes:
    return subprocess.run(command, cwd=directory, check=True, stdout=subprocess.PIPE).stdout


def create_authority(directory: Path, subject: str) -> None:
    directory.mkdir()
    (directory / "issued").mkdir()
    (directory / "index.txt").touch()
    (directory / "serial").write_text("1001\n", encoding="ascii")
    (directory / "crlnumber").write_text("01\n", encoding="ascii")
    (directory / "ca.cnf").write_text(CA_CONFIG, encoding="ascii")
    run(directory, "openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072",
        "-out", "root.key")
    run(directory, "openssl", "x509", "-new", "-key", "root.key", "-set_subject", subject,
        "-set_serial", "0x1000", "-not_before", CERTIFICATE_START, "-not_after", CERTIFICATE_END,
        "-extfile", "ca.cnf", "-extensions", "root", "-sha256", "-out", "root.pem")


def issue(directory: Path, name: str, subject: str, profile: str, *, p256: bool = False) -> None:
    key_options = ("ec", "-pkeyopt", "ec_paramgen_curve:prime256v1") if p256 else ("rsa:3072",)
    run(directory, "openssl", "req", "-new", "-newkey", *key_options, "-noenc", "-subj", subject,
        "-keyout", f"{name}.key", "-out", f"{name}.csr")
    run(directory, "openssl", "ca", "-config", "ca.cnf", "-batch", "-notext",
        "-extensions", profile, "-startdate", CERTIFICATE_START, "-enddate", CERTIFICATE_END,
        "-in", f"{name}.csr", "-out", f"{name}.pem")


def issue_crl(directory: Path) -> None:
    run(directory, "openssl", "ca", "-config", "ca.cnf", "-gencrl", "-crl_lastupdate",
        CRL_THIS_UPDATE, "-crl_nextupdate", CRL_NEXT_UPDATE, "-out", "list.crl.pem")
    run(directory, "openssl", "crl", "-in", "list.crl.pem", "-outform", "DER", "-out", "list.crl.der")


def certificate_der(certificate: Path) -> bytes:
    return run(certificate.parent, "openssl", "x509", "-in", certificate.name, "-outform", "DER")


def required(parent: ET.Element, xpath: str) -> ET.Element:
    nodes = parent.findall(xpath, NAMESPACES)
    if len(nodes) != 1:
        raise ValueError(f"Expected one fixture template node at {xpath}")
    return nodes[0]


def set_text(parent: ET.Element, xpath: str, value: str) -> None:
    required(parent, xpath).text = value


def base64_text(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def prepare_list(template: str, pointer_target: Path) -> ET.Element:
    document = ET.parse(FIXTURES / template).getroot()
    scheme = required(document, "tsl:SchemeInformation")
    set_text(scheme, "tsl:ListIssueDateTime", LIST_ISSUED_AT)
    set_text(scheme, "tsl:NextUpdate/tsl:dateTime", LIST_NEXT_UPDATE)
    set_text(scheme, "tsl:PointersToOtherTSL/tsl:OtherTSLPointer/tsl:ServiceDigitalIdentities/"
             "tsl:ServiceDigitalIdentity/tsl:DigitalId/tsl:X509Certificate",
             base64_text(certificate_der(pointer_target)))
    return document


def add_qeaa_service(document: ET.Element, directory: Path) -> None:
    services = required(document, "tsl:TrustServiceProviderList/tsl:TrustServiceProvider/tsl:TSPServices")
    ca_service = required(services, "tsl:TSPService")
    identity = "tsl:ServiceDigitalIdentity/tsl:DigitalId/tsl:X509Certificate"
    ca = required(ca_service, "tsl:ServiceInformation")
    # The Member State root remains the signed TLSO issuer service. The
    # separate QEAA leaf is the key that must appear in the credential chain.
    set_text(ca, identity, base64_text(certificate_der(directory / "root.pem")))
    set_text(ca, "tsl:StatusStartingTime", LIST_ISSUED_AT)
    qeaa_service = deepcopy(ca_service)
    qeaa = required(qeaa_service, "tsl:ServiceInformation")
    set_text(qeaa, "tsl:ServiceTypeIdentifier", "http://uri.etsi.org/TrstSvc/Svctype/EAA/Q")
    set_text(qeaa, "tsl:ServiceName/tsl:Name", "Synthetic QEAA Issuer")
    set_text(qeaa, identity, base64_text(certificate_der(directory / "qeaa-issuer.pem")))
    set_text(qeaa, "tsl:StatusStartingTime", QEAA_SERVICE_START)
    services.append(qeaa_service)


def sign_list(directory: Path, document: ET.Element, *, name: str = "signed.xml",
              issued_at: str = LIST_ISSUED_AT) -> Path:
    signature = required(document, "ds:Signature")
    signer_der = certificate_der(directory / "signer.pem")
    # XMLSec fills this placeholder from the same certificate it signs with.
    set_text(signature, "ds:KeyInfo/ds:X509Data/ds:X509Certificate", "")
    set_text(signature, "ds:SignatureValue", "")
    for value in signature.findall("ds:SignedInfo/ds:Reference/ds:DigestValue", NAMESPACES):
        value.text = ""
    properties = required(signature, ".//xades:SignedSignatureProperties")
    set_text(properties, "xades:SigningTime", issued_at)
    set_text(properties, "xades:SigningCertificateV2/xades:Cert/xades:CertDigest/ds:DigestValue",
             base64_text(hashlib.sha256(signer_der).digest()))
    ET.ElementTree(document).write(directory / "unsigned.xml", encoding="utf-8", xml_declaration=True)
    run(directory, "xmlsec1", "--sign", "--lax-key-search", "--enabled-reference-uris", "same-doc",
        "--id-attr:Id", f"{NAMESPACES['tsl']}:TrustServiceStatusList",
        "--id-attr:Id", f"{NAMESPACES['xades']}:SignedProperties",
        "--privkey-pem", "signer.key,signer.pem", "--output", name, "unsigned.xml")
    return directory / name


def sign_successor_publications(directory: Path, first: ET.Element) -> tuple[Path, Path]:
    successor = deepcopy(first)
    scheme = required(successor, "tsl:SchemeInformation")
    set_text(scheme, "tsl:TSLSequenceNumber", "2")
    set_text(scheme, "tsl:ListIssueDateTime", SUCCESSOR_ISSUED_AT)
    signed = sign_list(directory, successor, name="member-state-sequence-2.xml",
                       issued_at=SUCCESSOR_ISSUED_AT)

    # Change a signed service label while preserving the service key, type,
    # publication time and sequence so the consumer can detect equivocation.
    qeaa_service = required(successor, "tsl:TrustServiceProviderList/tsl:TrustServiceProvider/"
                            "tsl:TSPServices/tsl:TSPService[2]/tsl:ServiceInformation")
    set_text(qeaa_service, "tsl:ServiceName/tsl:Name", "Synthetic QEAA Issuer Alternate Publication")
    conflict = sign_list(directory, successor, name="member-state-sequence-2-conflict.xml",
                         issued_at=SUCCESSOR_ISSUED_AT)
    return signed, conflict


def sign_alternate_lotl(directory: Path, primary: ET.Element) -> Path:
    alternate = deepcopy(primary)
    set_text(alternate, "tsl:SchemeInformation/tsl:PointersToOtherTSL/"
             "tsl:OtherTSLPointer/tsl:TSLLocation", "https://example.test/alternate-mt.xml")
    return sign_list(directory, alternate, name="lotl-alternate-pointer.xml")


def generate(output: Path, *, publication_sequence: bool = False, p256_sd_jwt: bool = False) -> None:
    for prefix, uri in NAMESPACES.items():
        ET.register_namespace("" if prefix == "tsl" else prefix, uri)

    with TemporaryDirectory(prefix="ssi-qeaa-fixture-") as temporary:
        lotl = Path(temporary) / "lotl"
        member = Path(temporary) / "member-state"
        lotl_subject = "/C=EU/O=Test LOTL Operator/CN="
        member_subject = "/C=MT/O=Test Scheme Operator/CN="
        create_authority(lotl, lotl_subject + "Synthetic LOTL Root")
        create_authority(member, member_subject + "Synthetic Member State Root")
        issue(lotl, "signer", lotl_subject + "Synthetic LOTL Bootstrap Signer", "signer")
        issue(member, "signer", member_subject + "Synthetic Member State TLSO", "tlso")
        issue(member, "qeaa-issuer", member_subject + "Synthetic QEAA Issuer", "signer",
              p256=p256_sd_jwt)
        for directory in (lotl, member):
            issue_crl(directory)

        parent = prepare_list("signed_lotl.xml", member / "signer.pem")
        child = prepare_list("signed_tsl.xml", lotl / "signer.pem")
        add_qeaa_service(child, member)
        signed_parent = sign_list(lotl, parent)
        signed_child = sign_list(member, child)
        additional_documents = ()
        if publication_sequence:
            additional_documents = (*sign_successor_publications(member, child),
                                    sign_alternate_lotl(lotl, parent))
        if p256_sd_jwt:
            # Sign before the temporary issuer key is removed. The Rust example
            # uses the SSI status and disclosure APIs and JOSE's generated header.
            run(SSI_ROOT, "cargo", "run", "--locked", "--quiet", "-p",
                "identity-credential-trust-api", "--features", "native", "--example",
                "generate_qeaa_sd_jwt", "--", str(member))
            additional_documents += tuple(
                member / name for name in ("qeaa-credential.sd-jwt", "holder-public-key.sec1",
                                           "status-list.jwt", "status-public-key.sec1")
            )

        # Copy only the signed documents and public validation material.
        output.mkdir(parents=True, exist_ok=True)
        for source, name in (
            (signed_parent, "lotl.xml"),
            (lotl / "root.pem", "lotl-root.pem"),
            (lotl / "signer.pem", "lotl-signer.pem"),
            (lotl / "list.crl.der", "lotl.crl.der"),
            (signed_child, "member-state.xml"),
            (member / "root.pem", "member-state-root.pem"),
            (member / "list.crl.der", "member-state.crl.der"),
            (member / "qeaa-issuer.pem", "qeaa-issuer.pem"),
        ):
            shutil.copyfile(source, output / name)
        for document in additional_documents:
            shutil.copyfile(document, output / document.name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="directory for the signed public fixture files")
    parser.add_argument("--publication-sequence", action="store_true",
                        help="include a signed successor, a same-sequence conflict, and an alternate LOTL pointer")
    parser.add_argument("--p256-sd-jwt", action="store_true",
                        help="use a P-256 QEAA issuer and include a signed credential and status list")
    args = parser.parse_args()
    generate(args.output, publication_sequence=args.publication_sequence, p256_sd_jwt=args.p256_sd_jwt)
