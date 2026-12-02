"""
Regression tests for crypto hardening (GitHub issue #4 and follow-up fixes).
"""

import types

import pytest

import pqcdualusb.crypto as crypto
from pqcdualusb.crypto import HybridCrypto, PostQuantumCrypto, _derive_key_with_stored_params

PASSPHRASE = "correct horse battery staple"
SHARED_SECRET = bytes(range(32))


class _FakePqc:
    """Minimal stand-in for PostQuantumCrypto (no PQC library needed)."""
    kem_algorithm = "Kyber1024"
    sig_algorithm = "Dilithium3"

    def kem_encapsulate(self, public_key):
        return b"fake-kem-ciphertext", SHARED_SECRET

    def kem_decapsulate(self, secret_key, ciphertext):
        return SHARED_SECRET


@pytest.fixture
def hc():
    obj = HybridCrypto.__new__(HybridCrypto)
    obj.pqc = _FakePqc()
    obj.power_protection_enabled = False
    return obj


needs_argon2 = pytest.mark.skipif(not crypto.HAS_ARGON2, reason="argon2-cffi not installed")


# --- Misuse 1: KDF must be recorded and honoured -------------------------------------

def test_package_records_kdf(hc):
    pkg = hc.encrypt_with_pqc(b"hello world", PASSPHRASE)
    assert pkg["kdf"]["kdf"] in ("argon2id", "scrypt")


def test_scrypt_package_restores_when_argon2_now_available(hc, monkeypatch):
    """Created in a scrypt-only environment, restored where Argon2 is installed."""
    monkeypatch.setattr(crypto, "HAS_ARGON2", False)
    pkg = hc.encrypt_with_pqc(b"scrypt era data", PASSPHRASE)
    assert pkg["kdf"]["kdf"] == "scrypt"
    monkeypatch.undo()
    assert hc.decrypt_with_pqc(pkg, PASSPHRASE) == b"scrypt era data"


@needs_argon2
def test_decrypt_follows_packaged_kdf_not_local_selection(hc, monkeypatch):
    pkg = hc.encrypt_with_pqc(b"argon2 era data", PASSPHRASE)
    assert pkg["kdf"]["kdf"] == "argon2id"

    def _boom(*a, **k):
        raise AssertionError("local KDF selection must not be used")

    monkeypatch.setattr(HybridCrypto, "_derive_classical_key", _boom)
    assert hc.decrypt_with_pqc(pkg, PASSPHRASE) == b"argon2 era data"


@needs_argon2
def test_argon2_package_without_argon2_gives_explicit_error(hc, monkeypatch):
    pkg = hc.encrypt_with_pqc(b"data", PASSPHRASE)
    monkeypatch.setattr(crypto, "HAS_ARGON2", False)
    with pytest.raises(ValueError, match="Argon2id"):
        hc.decrypt_with_pqc(pkg, PASSPHRASE)


def test_unsupported_kdf_rejected():
    with pytest.raises(ValueError, match="Unsupported KDF"):
        _derive_key_with_stored_params(PASSPHRASE, b"s" * 32, {"kdf": "md5"})


@pytest.mark.parametrize("params", [
    {"kdf": "scrypt", "n": 2**40, "r": 8, "p": 1},
    {"kdf": "scrypt", "n": 3, "r": 8, "p": 1},
    {"kdf": "scrypt", "n": 2**15, "r": 10**6, "p": 1},
    {"kdf": "scrypt", "n": "abc"},
    {"kdf": "argon2id", "time_cost": 10**6, "memory_cost": 65536, "parallelism": 2},
    {"kdf": "argon2id", "time_cost": 4, "memory_cost": 2**40, "parallelism": 2},
])
def test_hostile_kdf_params_rejected(params):
    with pytest.raises(ValueError):
        _derive_key_with_stored_params(PASSPHRASE, b"s" * 32, params)


def test_legacy_package_without_kdf_still_decrypts(hc):
    pkg = hc.encrypt_with_pqc(b"legacy", PASSPHRASE)
    del pkg["kdf"]
    assert hc.decrypt_with_pqc(pkg, PASSPHRASE) == b"legacy"


# --- Misuse 2: max-size payloads must round-trip ---------------------------------------

def test_boundary_sizes_round_trip(hc, monkeypatch):
    limit = 64
    monkeypatch.setattr(crypto, "_MAX_PLAINTEXT_SIZE", limit)
    for size in range(limit - 15, limit + 1):
        data = b"x" * size
        pkg = hc.encrypt_with_pqc(data, PASSPHRASE)
        assert hc.decrypt_with_pqc(pkg, PASSPHRASE) == data
    with pytest.raises(ValueError, match="maximum size"):
        hc.encrypt_with_pqc(b"x" * (limit + 1), PASSPHRASE)


def test_decrypt_rejects_ciphertext_shorter_than_tag(hc):
    pkg = hc.encrypt_with_pqc(b"data", PASSPHRASE)
    pkg["ciphertext"] = "00" * 8
    with pytest.raises(ValueError, match="shorter"):
        hc.decrypt_with_pqc(pkg, PASSPHRASE)


def test_decrypt_rejects_oversized_ciphertext(hc, monkeypatch):
    monkeypatch.setattr(crypto, "_MAX_PLAINTEXT_SIZE", 32)
    pkg = hc.encrypt_with_pqc(b"data", PASSPHRASE)
    pkg["ciphertext"] = "00" * (32 + 16 + 1)
    with pytest.raises(ValueError, match="exceeds"):
        hc.decrypt_with_pqc(pkg, PASSPHRASE)


# --- Misuse 3: honest hybrid metadata ---------------------------------------------------

def test_password_only_package_not_marked_hybrid(hc):
    pkg = hc.encrypt_with_pqc(b"pw only", PASSPHRASE)
    assert pkg["hybrid_mode"] is False
    for field in ("kem_algorithm", "sig_algorithm", "kem_ciphertext"):
        assert field not in pkg
    assert "PQC" not in pkg["version"]
    assert hc.decrypt_with_pqc(pkg, PASSPHRASE) == b"pw only"


def test_hybrid_package_round_trip_and_metadata(hc):
    pkg = hc.encrypt_with_pqc(b"hybrid", PASSPHRASE, kem_public_key=b"pk")
    assert pkg["hybrid_mode"] is True
    assert pkg["kem_algorithm"] == "Kyber1024"
    assert "kem_ciphertext" in pkg
    assert hc.decrypt_with_pqc(pkg, PASSPHRASE, kem_secret_key=b"sk") == b"hybrid"


def test_hybrid_package_requires_kem_secret_key(hc):
    pkg = hc.encrypt_with_pqc(b"hybrid", PASSPHRASE, kem_public_key=b"pk")
    with pytest.raises(ValueError, match="kem_secret_key"):
        hc.decrypt_with_pqc(pkg, PASSPHRASE)


def test_empty_kem_public_key_not_silently_downgraded(hc):
    with pytest.raises(ValueError, match="empty"):
        hc.encrypt_with_pqc(b"data", PASSPHRASE, kem_public_key=b"")


def test_wrong_passphrase_fails_authentication(hc):
    pkg = hc.encrypt_with_pqc(b"data", PASSPHRASE)
    with pytest.raises(ValueError, match="Authentication failed"):
        hc.decrypt_with_pqc(pkg, "a totally different passphrase")


# --- Misuse 4: allow_fallback must be honoured on the final fallback ---------------------

class _BrokenOqs:
    class KeyEncapsulation:
        def __init__(self, *a, **k):
            raise RuntimeError("liboqs broken")

    Signature = KeyEncapsulation


def _force_oqs_failure(monkeypatch):
    monkeypatch.setattr(crypto, "HAS_CPP_PQC", False)
    monkeypatch.setattr(crypto, "HAS_RUST_PQC", False)
    monkeypatch.setattr(crypto, "HAS_OQS", True)
    monkeypatch.setattr(crypto, "oqs", _BrokenOqs, raising=False)


def test_constructor_failure_with_fallback_disabled_raises(monkeypatch):
    _force_oqs_failure(monkeypatch)
    with pytest.raises(RuntimeError, match="allow_fallback=False"):
        PostQuantumCrypto()
    with pytest.raises(RuntimeError, match="allow_fallback=False"):
        PostQuantumCrypto(allow_fallback=False)


def test_constructor_failure_with_fallback_enabled_goes_classical(monkeypatch):
    _force_oqs_failure(monkeypatch)
    with pytest.warns(RuntimeWarning, match="NOT quantum-safe"):
        pqc = PostQuantumCrypto(allow_fallback=True)
    assert pqc.backend == crypto.PqcBackend.NONE


def test_no_backend_at_all_still_raises(monkeypatch):
    monkeypatch.setattr(crypto, "HAS_CPP_PQC", False)
    monkeypatch.setattr(crypto, "HAS_RUST_PQC", False)
    monkeypatch.setattr(crypto, "HAS_OQS", False)
    with pytest.raises(RuntimeError):
        PostQuantumCrypto()


# --- Other: secure_zero_memory must not crash (UnboundLocalError on `ctypes`) ------------

def test_secure_zero_memory_zeroes_buffer():
    from pqcdualusb.security import secure_zero_memory
    buf = bytearray(b"secret-material")
    secure_zero_memory(buf)
    assert buf == bytearray(len(buf))
