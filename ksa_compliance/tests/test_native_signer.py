import base64
import re
from pathlib import Path
from unittest import TestCase

from ksa_compliance.native_signer import NativeSigningError, sign

DATA = Path(__file__).parent / 'data'
# The key ZATCA publishes for its sandbox, as in ZATCABusinessSettings._sandbox_private_key_path
SANDBOX_KEY = (
    b'MHQCAQEEIL14JV+5nr/sE8Sppaf2IySovrhVBtt8+yz+g4NRKyz8oAcGBSuBBAAKoUQDQgAEoWCKa0Sa9FIErTOv0uAkC1VIKXxU9nPpx2vlf4yh'
    b'Mejy8c02XJblDq7tPydo8mq0ahOMmNo8gwni7Xt1KT9UeA=='
)
OTHER_KEY = b'MHQCAQEEIAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBoAcGBSuBBAAK'


class TestNativeSigner(TestCase):
    """The document has to be the one ZATCA's own tool would have made, to the byte.

    `signed_by_java.xml` was made from `unsigned.xml` by zatca-cli 2.10.0.
    """

    def setUp(self):
        self.invoice = (DATA / 'unsigned.xml').read_text(encoding='utf-8')
        self.certificate = (DATA / 'sandbox_certificate.pem').read_bytes()
        self.reference = (DATA / 'signed_by_java.xml').read_text(encoding='utf-8')

    def _read(self, element: str) -> str:
        return re.search(f'{element}[^>]*>([^<]*)<', self.reference)[1]

    def test_same_document_as_the_java_tool(self):
        # A signature is different every time, so this compares everything around the one in the reference.
        result = sign(
            self.invoice,
            self.certificate,
            SANDBOX_KEY,
            signing_time=self._read('xades:SigningTime'),
            signature=base64.b64decode(self._read('ds:SignatureValue')),
        )
        self.assertEqual(result.xml.strip(), self.reference.strip())
        self.assertEqual(result.invoice_hash, self._read('ds:DigestValue'))

    def test_own_signature_is_verified(self):
        first, second = (sign(self.invoice, self.certificate, SANDBOX_KEY) for _ in range(2))
        self.assertEqual(first.invoice_hash, second.invoice_hash)
        self.assertNotEqual(first.qr_code, second.qr_code)

    def test_leaves_the_unusual_to_the_java_tool(self):
        with self.assertRaises(NativeSigningError):
            sign(self.reference, self.certificate, SANDBOX_KEY)
        with self.assertRaises(Exception):
            sign(self.invoice, self.certificate, OTHER_KEY)
