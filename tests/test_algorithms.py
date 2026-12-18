import pytest

from qready.algorithms import Status, classify, worst


@pytest.mark.parametrize(("name", "status"), [
    ("X25519MLKEM768", Status.HYBRID),
    ("mlkem768x25519-sha256", Status.HYBRID),
    ("sntrup761x25519-sha512@openssh.com", Status.HYBRID),
    ("ML-KEM-768", Status.QUANTUM_SAFE),
    ("ML-DSA-65", Status.QUANTUM_SAFE),
    ("SLH-DSA-SHA2-128s", Status.QUANTUM_SAFE),
    ("RS256", Status.QUANTUM_VULNERABLE),
    ("PS256", Status.QUANTUM_VULNERABLE),
    ("ES256", Status.QUANTUM_VULNERABLE),
    ("EdDSA", Status.QUANTUM_VULNERABLE),
    ("RSA-OAEP-256", Status.QUANTUM_VULNERABLE),
    ("ECDH-ES+A256KW", Status.QUANTUM_VULNERABLE),
    ("X25519", Status.QUANTUM_VULNERABLE),
    ("curve25519-sha256", Status.QUANTUM_VULNERABLE),
    ("ecdh-sha2-nistp256", Status.QUANTUM_VULNERABLE),
    ("diffie-hellman-group14-sha256", Status.QUANTUM_VULNERABLE),
    ("ecdsa-sha2-nistp256", Status.QUANTUM_VULNERABLE),
    ("rsa-sha2-512", Status.QUANTUM_VULNERABLE),
    ("ssh-ed25519", Status.QUANTUM_VULNERABLE),
    ("sha256WithRSAEncryption", Status.QUANTUM_VULNERABLE),
    ("MD5", Status.CLASSICAL_WEAK),
    ("sha1WithRSAEncryption", Status.CLASSICAL_WEAK),
    ("diffie-hellman-group1-sha1", Status.CLASSICAL_WEAK),
    ("hmac-sha1", Status.CLASSICAL_WEAK),
    ("3des-cbc", Status.CLASSICAL_WEAK),
    ("TLSv1", Status.CLASSICAL_WEAK),
    ("TLSv1.1", Status.CLASSICAL_WEAK),
    ("none", Status.CLASSICAL_WEAK),
    ("ssh-dss", Status.CLASSICAL_WEAK),
    ("AES-256-GCM", Status.QUANTUM_SAFE),
    ("aes128-ctr", Status.QUANTUM_SAFE),
    ("chacha20-poly1305@openssh.com", Status.QUANTUM_SAFE),
    ("hmac-sha2-256-etm@openssh.com", Status.QUANTUM_SAFE),
    ("SHA-384", Status.QUANTUM_SAFE),
])
def test_classify(name, status):
    assert classify(name).status == status, name


def test_tls13_is_not_legacy():
    assert classify("TLSv1.3").status != Status.CLASSICAL_WEAK
    assert classify("TLSv1.2").status != Status.CLASSICAL_WEAK


def test_rsa_size():
    assert classify("RSA", key_bits=1024).status == Status.CLASSICAL_WEAK
    assert classify("RSA", key_bits=2048).status == Status.QUANTUM_VULNERABLE
    assert classify("RSA").nist_disallowed == 2035


def test_worst():
    assert worst([Status.QUANTUM_SAFE, Status.QUANTUM_VULNERABLE]) == Status.QUANTUM_VULNERABLE
    assert worst([Status.HYBRID, Status.CLASSICAL_WEAK]) == Status.CLASSICAL_WEAK
