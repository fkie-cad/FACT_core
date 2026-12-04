from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from ..code.crypto_material import AnalysisPlugin
from ..internal.key_parser import get_key_info

if TYPE_CHECKING:
    from analysis.plugin import AnalysisPluginV0

TEST_DATA_DIR = Path(__file__).parent / 'data'


def _rule_match(
    analysis_plugin: AnalysisPlugin,
    filename: str,
    expected_count: int = 1,
    expected_rule: str | None = None,
):
    test_file = TEST_DATA_DIR / filename
    assert test_file.is_file(), 'test file is missing'
    with test_file.open('rb') as fp:
        result = analysis_plugin.analyze(fp, None, None)
    number_of_rules = len(result.matches)
    assert number_of_rules == expected_count, f'Number of results is {number_of_rules} but should be {expected_count}'
    if expected_rule is not None:
        matching_rules = {m.rule for m in result.matches}
        assert expected_rule in matching_rules, f'Expected rule {expected_rule} missing'
    assert all(bool(item) for m in result.matches for item in m.material)


@pytest.mark.AnalysisPluginTestConfig(plugin_class=AnalysisPlugin)
class TestCryptoMaterial:
    def test_gnupg(self, analysis_plugin):
        _rule_match(analysis_plugin, '0x6C2DF2C5-pub.asc', expected_count=2, expected_rule='PgpPublicKeyBlock')

    def test_ssh_public(self, analysis_plugin):
        _rule_match(analysis_plugin, 'id_rsa.pub', expected_rule='SshPublicKey')

    def test_ssh_private(self, analysis_plugin):
        _rule_match(analysis_plugin, 'id_rsa', expected_rule='SshRsaPrivateKeyBlock')

    def test_ssh_dsa_private(self, analysis_plugin):
        _rule_match(analysis_plugin, 'dsa_priv.pem', expected_rule='SshDsaPrivateKeyBlock')

    def test_ssh_private_encrypted(self, analysis_plugin):
        _rule_match(analysis_plugin, 'id_rsa_encrypted', expected_rule='SshEncryptedRsaPrivateKeyBlock')

    def test_openssh_private_ed25519(self, analysis_plugin):
        _rule_match(analysis_plugin, 'id_ed25519', expected_rule='OpenSshPrivateKey')

    def test_openssh_private_ecdsa(self, analysis_plugin):
        _rule_match(analysis_plugin, 'id_ecdsa', expected_rule='OpenSshPrivateKey')

    def test_openssh_private_rsa(self, analysis_plugin):
        _rule_match(analysis_plugin, 'openssh_key', expected_rule='OpenSshPrivateKey')

    def test_ssh_public_ed25519(self, analysis_plugin):
        _rule_match(analysis_plugin, 'id_ed25519.pub', expected_rule='SshPublicKey')

    def test_ssh_public_ecdsa(self, analysis_plugin):
        _rule_match(analysis_plugin, 'id_ecdsa.pub', expected_rule='SshPublicKey')

    def test_ec_private_pem(self, analysis_plugin):
        _rule_match(analysis_plugin, 'ec_priv.pem', expected_rule='EcPrivateKey')

    def test_ec_private_der(self, analysis_plugin):
        _rule_match(analysis_plugin, 'ec_priv.der', expected_rule='EcPrivateKeyDer')

    def test_encrypted_pkcs8_pem(self, analysis_plugin):
        _rule_match(analysis_plugin, 'enc_pkcs8.pem', expected_rule='EncryptedPrivateKey')

    def test_encrypted_pkcs8_der(self, analysis_plugin):
        _rule_match(analysis_plugin, 'enc_pkcs8.der', expected_rule='EncryptedPrivateKeyDer')

    def test_pkcs7_signed_data(self, analysis_plugin):
        _rule_match(analysis_plugin, 'pkcs7.der', expected_rule='Pkcs7SignedData')

    def test_certificate_request(self, analysis_plugin):
        _rule_match(analysis_plugin, 'csr.pem', expected_rule='CertificateRequest')

    def test_pkcs1_rsa_der(self, analysis_plugin):
        _rule_match(analysis_plugin, 'pkcs1_rsa.der', expected_rule='Pkcs1RsaPrivateKey')

    def test_pkcs1_rsa(self, analysis_plugin):
        _rule_match(analysis_plugin, 'pkcs', expected_rule='Pkcs1RsaPrivateKey')

    def test_pkcs8(self, analysis_plugin):
        # PKCS#8 wraps a PKCS#1 key, so the embedded key is detected as well
        _rule_match(analysis_plugin, 'pkcs8_priv.der', expected_count=2, expected_rule='Pkcs8PrivateKey')

    def test_pkcs12(self, analysis_plugin):
        _rule_match(analysis_plugin, 'pkcs12', expected_rule='Pkcs12Certificate')

    def test_ssl_key(self, analysis_plugin):
        _rule_match(analysis_plugin, 'ssl.key', expected_rule='SSLPrivateKey')

    def test_ssl_cert(self, analysis_plugin):
        _rule_match(analysis_plugin, 'ssl.crt', expected_rule='SSLCertificate')

    def test_ssl_cert_ca_variant(self, analysis_plugin):
        _rule_match(analysis_plugin, 'ca_cert.crt', expected_rule='SSLCertificate')

    def test_ssl_cert_trusted_variant(self, analysis_plugin):
        _rule_match(analysis_plugin, 'trusted_cert.crt', expected_rule='SSLCertificate')

    def test_ssl_cert_x509_variant(self, analysis_plugin):
        _rule_match(analysis_plugin, 'x509_cert.crt', expected_rule='SSLCertificate')

    def test_pkcs7_pem(self, analysis_plugin):
        _rule_match(analysis_plugin, 'pkcs7.pem', expected_rule='Pkcs7Pem')

    def test_tss2_private_key(self, analysis_plugin):
        _rule_match(analysis_plugin, 'tss2_private_key.pem', expected_rule='Tss2PrivateKey')

    def test_tss2_key_blob(self, analysis_plugin):
        _rule_match(analysis_plugin, 'tss2_key_blob.pem', expected_rule='Tss2KeyBlob')

    def test_openvpn_static_key(self, analysis_plugin):
        _rule_match(analysis_plugin, 'openvpn_static.key', expected_rule='OpenVpnStaticKey')

    def test_generic_public_key(self, analysis_plugin):
        _rule_match(analysis_plugin, 'generic_public_key', expected_rule='genericPublicKey')

    def test_no_false_positives(self, analysis_plugin):
        _rule_match(analysis_plugin, 'FP_test', 0)

    def test_der_error(self, analysis_plugin):
        _rule_match(analysis_plugin, 'error.der', 0)

    def test_false_positive_ssl_cert(self, analysis_plugin):
        _rule_match(analysis_plugin, 'ssl_fp.file', 0)

    def test_false_positive_pkcs_cert(self, analysis_plugin):
        _rule_match(analysis_plugin, 'pkcs_fp.file', 0)

    def test_summary_and_tags(self, analysis_plugin: AnalysisPluginV0):
        test_file = TEST_DATA_DIR / 'id_rsa'
        assert test_file.is_file(), 'test file is missing'
        with test_file.open('rb') as fp:
            result = analysis_plugin.analyze(fp, None, None)
            summary = analysis_plugin.summarize(result)
            tags = analysis_plugin.get_tags(result, summary)
        assert summary == ['SshRsaPrivateKeyBlock']
        assert len(tags) == 1
        assert tags[0].name == 'private_key_inside'

    def test_no_private_tag_on_certificate_request(self, analysis_plugin: AnalysisPluginV0):
        test_file = TEST_DATA_DIR / 'csr.pem'
        assert test_file.is_file(), 'test file is missing'
        with test_file.open('rb') as fp:
            result = analysis_plugin.analyze(fp, None, None)
            summary = analysis_plugin.summarize(result)
            tags = analysis_plugin.get_tags(result, summary)
        assert summary == ['CertificateRequest']
        assert tags == []

    def test_tss2_private_key_has_private_tag(self, analysis_plugin: AnalysisPluginV0):
        test_file = TEST_DATA_DIR / 'tss2_private_key.pem'
        assert test_file.is_file(), 'test file is missing'
        with test_file.open('rb') as fp:
            result = analysis_plugin.analyze(fp, None, None)
            summary = analysis_plugin.summarize(result)
            tags = analysis_plugin.get_tags(result, summary)
        assert 'Tss2PrivateKey' in summary
        assert any(tag.name == 'private_key_inside' for tag in tags)

    def test_tss2_key_blob_no_private_tag(self, analysis_plugin: AnalysisPluginV0):
        test_file = TEST_DATA_DIR / 'tss2_key_blob.pem'
        assert test_file.is_file(), 'test file is missing'
        with test_file.open('rb') as fp:
            result = analysis_plugin.analyze(fp, None, None)
            summary = analysis_plugin.summarize(result)
            tags = analysis_plugin.get_tags(result, summary)
        assert 'Tss2KeyBlob' in summary
        assert tags == []


# the expected values are those of `openssl pkey -text` / `openssl x509 -text` / `ssh-keygen -l` for the test files
@pytest.mark.AnalysisPluginTestConfig(plugin_class=AnalysisPlugin)
@pytest.mark.parametrize(
    ('filename', 'expected_key_info'),
    [
        ('ssl.key', ['RSA 1024 bit']),
        ('id_rsa', ['RSA 8192 bit']),
        ('dsa_priv.pem', ['DSA 2048 bit']),
        ('ec_priv.pem', ['EC 256 bit (secp256r1)']),
        ('ec_priv.der', ['EC 256 bit (secp256r1)']),
        ('openssh_key', ['RSA 2048 bit']),
        ('id_ecdsa', ['EC 256 bit (secp256r1)']),
        ('id_ed25519', ['Ed25519']),
        ('pkcs', ['RSA 1024 bit']),
        ('pkcs1_rsa.der', ['RSA 2048 bit']),
        ('pkcs8_priv.der', ['RSA 2048 bit', 'RSA 2048 bit']),
        ('generic_public_key', ['RSA 1024 bit']),
        ('id_rsa.pub', ['RSA 2048 bit']),
        ('id_ecdsa.pub', ['EC 256 bit (secp256r1)']),
        ('id_ed25519.pub', ['Ed25519']),
        ('csr.pem', ['RSA 2048 bit']),
        ('ssl.crt', ['RSA 2048 bit']),
        ('ca_cert.crt', ['RSA 2048 bit']),
        ('pkcs7.der', ['RSA 2048 bit']),
        ('id_rsa_encrypted', ['encrypted']),
        ('enc_pkcs8.pem', ['encrypted']),
        ('enc_pkcs8.der', ['encrypted']),
        ('0x6C2DF2C5-pub.asc', [None, None]),  # PgpPublicKeyBlock and PgpPublicKeyBlock_GnuPG
        ('openvpn_static.key', [None]),
    ],
)
def test_key_info(analysis_plugin, filename, expected_key_info):
    with (TEST_DATA_DIR / filename).open('rb') as fp:
        result = analysis_plugin.analyze(fp, None, None)
    assert all(len(match.key_info) == len(match.material) for match in result.matches)
    assert [info for match in result.matches for info in match.key_info] == expected_key_info


@pytest.mark.parametrize(
    ('material', 'expected'),
    [
        # OpenSSL text dumps without the key type (as newer OpenSSL versions write them)
        ('Private-Key: (2048 bit, 2 primes)\nmodulus:\n    00:b6', 'RSA 2048 bit'),
        ('Private-Key: (256 bit)\npriv:\n    71:e1\nASN1 OID: prime256v1\n', 'EC 256 bit (prime256v1)'),
        ('Private-Key: (2048 bit)\npriv:\n    1f', '2048 bit'),
        (
            'Certificate:\n    Data:\n        Subject Public Key Info:\n'
            '            Public Key Algorithm: id-ecPublicKey\n'
            '                Public-Key: (384 bit)\n                ASN1 OID: secp384r1\n',
            'EC 384 bit (secp384r1)',
        ),
        ('Certificate:\n    Data:\n            Public Key Algorithm: ED25519\n', 'Ed25519'),
        ('-----BEGIN PRIVATE KEY-----\nnot base64\n-----END PRIVATE KEY-----\n', None),
        ('something else', None),
    ],
)
def test_get_key_info_text(material, expected):
    assert get_key_info(material) == expected
