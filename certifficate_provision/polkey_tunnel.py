import hashlib
import hmac
import json
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

LABEL = b"polkey-tunnel-v2"


def _public_bytes(key):
    return key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def _load_public(data):
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), data)


class Tunnel:
    def __init__(self, ser):
        self.ser = ser
        self.identity = None
        self.pairing_code = None
        self._send_key = None
        self._receive_key = None
        self._send_counter = 0
        self._receive_counter = -1

    @property
    def open(self):
        return self._send_key is not None

    def drop(self):
        self._send_key = None
        self._receive_key = None

    def handshake(self, timeout=5):
        self.drop()
        private = ec.generate_private_key(ec.SECP256R1(), default_backend())
        host_public = _public_bytes(private.public_key())
        self.ser.reset_input_buffer()
        self.ser.write(b"DH_INIT:" + host_public.hex().encode() + b"\n")
        end = time.time() + timeout
        while time.time() < end:
            line = self.ser.readline().decode(errors="replace").strip()
            if line.startswith("DH_ACK:"):
                break
        else:
            raise RuntimeError("No handshake reply from the device")
        device_public, identity, signature = (bytes.fromhex(p) for p in line[7:].split(":"))
        transcript = LABEL + host_public + device_public
        der = encode_dss_signature(int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big"))
        _load_public(identity).verify(der, transcript, ec.ECDSA(hashes.SHA256()))
        shared = private.exchange(ec.ECDH(), _load_public(device_public))
        base = hashlib.sha256(shared).digest()
        self._send_key = AESGCM(hmac.new(base, b"h2d" + transcript, hashlib.sha256).digest())
        self._receive_key = AESGCM(hmac.new(base, b"d2h" + transcript, hashlib.sha256).digest())
        self._send_counter = 0
        self._receive_counter = -1
        self.identity = identity
        digest = hashlib.sha256(identity).hexdigest()[:8].upper()
        self.pairing_code = digest[:4] + "-" + digest[4:]

    def frame(self, obj):
        nonce = bytes(4) + self._send_counter.to_bytes(8, "big")
        self._send_counter += 1
        body = self._send_key.encrypt(nonce, json.dumps(obj).encode(), None)
        return b"ENC:" + nonce.hex().encode() + b":" + body.hex().encode() + b"\n"

    def send(self, obj):
        data = self.frame(obj)
        self.ser.write(data)
        self.ser.flush()
        return data

    def decode(self, line):
        if not self.open or not line.startswith("ENC:"):
            return None
        try:
            nonce_hex, body_hex = line[4:].split(":")
            nonce = bytes.fromhex(nonce_hex)
            counter = int.from_bytes(nonce[4:], "big")
            if counter <= self._receive_counter:
                return None
            plain = self._receive_key.decrypt(nonce, bytes.fromhex(body_hex), None)
        except (ValueError, InvalidTag):
            return None
        self._receive_counter = counter
        return json.loads(plain.decode())
