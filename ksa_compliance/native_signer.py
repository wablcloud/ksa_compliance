"""Signs an e-invoice inside the process instead of starting ZATCA's Java tool for it.

The Java tool needs seconds just to start, and an invoice cannot be printed before it is signed. This produces the same
document: the same canonical form, digests, XAdES properties and QR tags. `tests/test_native_signer.py` compares the two
byte by byte.

Anything out of the ordinary raises, and the caller falls back to the Java tool.
"""

import base64
import hashlib
from datetime import datetime
from typing import NamedTuple, Optional
from xml.sax.saxutils import escape

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from lxml import etree

CBC = '{urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2}'
CAC = '{urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2}'
EXT = '{urn:oasis:names:specification:ubl:schema:xsd:CommonExtensionComponents-2}'
XADES_NS = ' xmlns:xades="http://uri.etsi.org/01903/v1.3.2#"'
DS_NS = ' xmlns:ds="http://www.w3.org/2000/09/xmldsig#"'
SUPPLIER = '<cac:AccountingSupplierParty>'

# The spacing below is part of what is signed: ZATCA hashes the properties as text.
EXTENSIONS = """<ext:UBLExtensions>
    <ext:UBLExtension>
        <ext:ExtensionURI>urn:oasis:names:specification:ubl:dsig:enveloped:xades</ext:ExtensionURI>
        <ext:ExtensionContent>
            <sig:UBLDocumentSignatures xmlns:sig="urn:oasis:names:specification:ubl:schema:xsd:CommonSignatureComponents-2" xmlns:sac="urn:oasis:names:specification:ubl:schema:xsd:SignatureAggregateComponents-2" xmlns:sbc="urn:oasis:names:specification:ubl:schema:xsd:SignatureBasicComponents-2">
                <sac:SignatureInformation> 
                    <cbc:ID>urn:oasis:names:specification:ubl:signature:1</cbc:ID>
                    <sbc:ReferencedSignatureID>urn:oasis:names:specification:ubl:signature:Invoice</sbc:ReferencedSignatureID>
                    <ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Id="signature">
                        <ds:SignedInfo>
                            <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2006/12/xml-c14n11"/>
                            <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"/>
                            <ds:Reference Id="invoiceSignedData" URI="">
                                <ds:Transforms>
                                    <ds:Transform Algorithm="http://www.w3.org/TR/1999/REC-xpath-19991116">
                                        <ds:XPath>not(//ancestor-or-self::ext:UBLExtensions)</ds:XPath>
                                    </ds:Transform>
                                    <ds:Transform Algorithm="http://www.w3.org/TR/1999/REC-xpath-19991116">
                                        <ds:XPath>not(//ancestor-or-self::cac:Signature)</ds:XPath>
                                    </ds:Transform>
                                    <ds:Transform Algorithm="http://www.w3.org/TR/1999/REC-xpath-19991116">
                                        <ds:XPath>not(//ancestor-or-self::cac:AdditionalDocumentReference[cbc:ID='QR'])</ds:XPath>
                                    </ds:Transform>
                                    <ds:Transform Algorithm="http://www.w3.org/2006/12/xml-c14n11"/>
                                </ds:Transforms>
                                <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
                                <ds:DigestValue>{invoice_hash}</ds:DigestValue>
                            </ds:Reference>
                            <ds:Reference Type="http://www.w3.org/2000/09/xmldsig#SignatureProperties" URI="#xadesSignedProperties">
                                <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
                                <ds:DigestValue>{properties_hash}</ds:DigestValue>
                            </ds:Reference>
                        </ds:SignedInfo>
                        <ds:SignatureValue>{signature}</ds:SignatureValue>
                        <ds:KeyInfo>
                            <ds:X509Data>
                                <ds:X509Certificate>{certificate}</ds:X509Certificate>
                            </ds:X509Data>
                        </ds:KeyInfo>
                        <ds:Object>
                            <xades:QualifyingProperties xmlns:xades="http://uri.etsi.org/01903/v1.3.2#" Target="signature">
                                <xades:SignedProperties Id="xadesSignedProperties">
                                    <xades:SignedSignatureProperties>
                                        <xades:SigningTime>{signing_time}</xades:SigningTime>
                                        <xades:SigningCertificate>
                                            <xades:Cert>
                                                <xades:CertDigest>
                                                    <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
                                                    <ds:DigestValue>{certificate_hash}</ds:DigestValue>
                                                </xades:CertDigest>
                                                <xades:IssuerSerial>
                                                    <ds:X509IssuerName>{issuer}</ds:X509IssuerName>
                                                    <ds:X509SerialNumber>{serial}</ds:X509SerialNumber>
                                                </xades:IssuerSerial>
                                            </xades:Cert>
                                        </xades:SigningCertificate>
                                    </xades:SignedSignatureProperties>
                                </xades:SignedProperties>
                            </xades:QualifyingProperties>
                        </ds:Object>
                    </ds:Signature>
                </sac:SignatureInformation>
            </sig:UBLDocumentSignatures>
        </ext:ExtensionContent>
    </ext:UBLExtension>
</ext:UBLExtensions>"""

QR_AND_SIGNATURE = """<cac:AdditionalDocumentReference>
        <cbc:ID>QR</cbc:ID>
        <cac:Attachment>
            <cbc:EmbeddedDocumentBinaryObject mimeCode="text/plain">{qr_code}</cbc:EmbeddedDocumentBinaryObject>
        </cac:Attachment>
</cac:AdditionalDocumentReference><cac:Signature>
      <cbc:ID>urn:oasis:names:specification:ubl:signature:Invoice</cbc:ID>
      <cbc:SignatureMethod>urn:oasis:names:specification:ubl:dsig:enveloped:xades</cbc:SignatureMethod>
</cac:Signature>"""


class NativeSigningError(Exception):
    """The invoice needs the Java tool."""


class SignedInvoice(NamedTuple):
    xml: str
    invoice_hash: str
    qr_code: str


def sign(
    invoice_xml: str,
    certificate_file: bytes,
    private_key_file: bytes,
    signing_time: Optional[str] = None,
    signature: Optional[bytes] = None,
) -> SignedInvoice:
    """`signing_time` and `signature` are only given by the test that compares this with the Java tool."""
    root = etree.fromstring(invoice_xml.encode(), etree.XMLParser(resolve_entities=False, no_network=True))
    if root.find(f'{EXT}UBLExtensions') is not None or root.find(f'{CAC}Signature') is not None:
        raise NativeSigningError('The invoice is signed already')

    canonical = etree.tostring(root, method='c14n').decode()
    if canonical.count(SUPPLIER) != 1:
        raise NativeSigningError('Unexpected supplier element')

    certificate_file = certificate_file.strip()
    certificate = _load_certificate(certificate_file)
    key = _load_private_key(private_key_file)
    if key.public_key() != certificate.public_key():
        raise NativeSigningError('The private key does not belong to the certificate')

    digest = hashlib.sha256(canonical.encode()).digest()
    invoice_hash = base64.b64encode(digest).decode()
    if signature is None:
        signature = key.sign(digest, ec.ECDSA(hashes.SHA256()))
    certificate.public_key().verify(signature, digest, ec.ECDSA(hashes.SHA256()))

    certificate_text = base64.b64encode(certificate_file).decode()
    extensions = _fill(
        EXTENSIONS,
        invoice_hash=invoice_hash,
        signature=base64.b64encode(signature).decode(),
        certificate=certificate_text,
        certificate_hash=_hex_digest(certificate_text),
        signing_time=signing_time or datetime.now().strftime('%Y-%m-%dT%H:%M:%S'),
        issuer=escape(_issuer(certificate)),
        serial=str(certificate.serial_number),
    )
    extensions = _fill(extensions, properties_hash=_hex_digest(_signed_properties(extensions)))

    qr_code = _qr_code(root, invoice_hash, signature, certificate)
    opening_end = canonical.index('>') + 1
    supplier = canonical.index(SUPPLIER)
    xml = ''.join(
        (
            '<?xml version="1.0" encoding="UTF-8"?>\n',
            canonical[:opening_end],
            extensions,
            canonical[opening_end:supplier],
            _fill(QR_AND_SIGNATURE, qr_code=qr_code),
            canonical[supplier:],
        )
    )
    return SignedInvoice(xml, invoice_hash, qr_code)


def _fill(template: str, **values: str) -> str:
    for name, value in values.items():
        template = template.replace('{' + name + '}', value)
    return template


def _hex_digest(text: str) -> str:
    return base64.b64encode(hashlib.sha256(text.encode()).hexdigest().encode()).decode()


def _signed_properties(extensions: str) -> str:
    """The properties as they read on their own: every element carries the namespace it uses."""
    start = extensions.index('<xades:SignedProperties')
    end = extensions.index('</xades:SignedProperties>') + len('</xades:SignedProperties>')
    text = extensions[start:end].replace('<xades:SignedProperties', '<xades:SignedProperties' + XADES_NS, 1)
    for name in ('DigestMethod', 'DigestValue', 'X509IssuerName', 'X509SerialNumber'):
        text = text.replace(f'<ds:{name}', f'<ds:{name}{DS_NS}')
    return text


def _load_certificate(content: bytes) -> x509.Certificate:
    lines = [line.strip() for line in content.splitlines()]
    body = b''.join(line for line in lines if line and not line.startswith(b'-----'))
    return x509.load_der_x509_certificate(base64.b64decode(body))


def _load_private_key(content: bytes) -> ec.EllipticCurvePrivateKey:
    lines = [line.strip() for line in content.splitlines()]
    body = b''.join(line for line in lines if line and not line.startswith(b'-----'))
    key = serialization.load_der_private_key(base64.b64decode(body), password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise NativeSigningError('Not an elliptic curve key')
    return key


def _issuer(certificate: x509.Certificate) -> str:
    """The issuer the way Java writes it: last part first, separated by a comma and a space."""
    names = {'2.5.4.3': 'CN', '2.5.4.6': 'C', '2.5.4.7': 'L', '2.5.4.8': 'ST', '2.5.4.10': 'O', '2.5.4.11': 'OU'}
    names['0.9.2342.19200300.100.1.25'] = 'DC'
    parts = []
    for rdn in reversed(certificate.issuer.rdns):
        attributes = list(rdn)
        if len(attributes) != 1 or attributes[0].oid.dotted_string not in names:
            raise NativeSigningError('Unusual certificate issuer')
        value = str(attributes[0].value)
        if any(c in value for c in ',+"\\<>;=\n') or value != value.strip():
            raise NativeSigningError('Unusual certificate issuer')
        parts.append(f'{names[attributes[0].oid.dotted_string]}={value}')
    return ', '.join(parts)


def _text(root, path: str) -> str:
    value = root.findtext(path)
    if not value:
        raise NativeSigningError(f'Missing {path}')
    return value


def _qr_code(root, invoice_hash: str, signature: bytes, certificate: x509.Certificate) -> str:
    party = f'{CAC}AccountingSupplierParty/{CAC}Party/'
    public_key = certificate.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    values = [
        _text(root, f'{party}{CAC}PartyLegalEntity/{CBC}RegistrationName').encode(),
        _text(root, f'{party}{CAC}PartyTaxScheme/{CBC}CompanyID').encode(),
        f'{_text(root, f"{CBC}IssueDate")}T{_text(root, f"{CBC}IssueTime")}'.encode(),
        _text(root, f'{CAC}LegalMonetaryTotal/{CBC}PayableAmount').encode(),
        _text(root, f'{CAC}TaxTotal/{CBC}TaxAmount').encode(),
        invoice_hash.encode(),
        base64.b64encode(signature),
        public_key,
        certificate.signature,
    ]
    return base64.b64encode(b''.join(_tlv(tag, value) for tag, value in enumerate(values, start=1))).decode()


def _tlv(tag: int, value: bytes) -> bytes:
    if len(value) > 255:
        raise NativeSigningError('A QR value is too long')
    # From 128 on, the length is announced by a byte of its own (BER), as the Java tool does.
    length = bytes((0x81, len(value))) if len(value) > 127 else bytes((len(value),))
    return bytes((tag,)) + length + value
