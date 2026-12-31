#!/usr/bin/env python3
"""Генератор фикстуры abi/tests/tls13.rs (WP16.5.5).

НЕ запускается тестами: печатает константы, вставленные в tls13.rs.
Воспроизводит детерминированный handshake фейк-сервера из теста:
фиксированные random/secret клиента и сервера, Ed25519-сертификат
example.com, подписи CertificateVerify для обычного потока и потока
с HelloRetryRequest (Ed25519 детерминирован, RFC 8032).

Ключ/сертификат (только тестовый материал, не для продакшена):
  openssl genpkey -algorithm ed25519 -out key.pem
  openssl req -new -x509 -key key.pem -out cert.pem -days 3650 \
      -subj "/CN=example.com" -addext "subjectAltName=DNS:example.com"
  openssl x509 -in cert.pem -outform DER -out cert.der
  openssl pkey -in key.pem -outform DER -out key.der
Запуск: python3 gen_tls13_fixture.py cert.der key.der
Фикстура перегенерирована целиком (новый ключ), когда в
signature_algorithms ClientHello добавился ecdsa_secp384r1_sha384
(0x0503): transcript изменился, а старого ключа в репозитории нет.
Подпись проверяется независимо:
  openssl pkeyutl -verify -pubin -inkey pub.pem -rawin -in content -sigfile sig
"""
import hashlib
import sys

# --- X25519 (RFC 7748), чистая арифметика для фикстуры ---
P = 2**255 - 19

def x25519(scalar: bytes, u: int = 9) -> bytes:
    k = bytearray(scalar)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    n = int.from_bytes(k, "little")
    x1, x2, z2, x3, z3, swap = u, 1, 0, u, 1, 0
    for t in range(254, -1, -1):
        bit = (n >> t) & 1
        swap ^= bit
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = bit
        a, aa = (x2 + z2) % P, pow(x2 + z2, 2, P)
        b, bb = (x2 - z2) % P, pow(x2 - z2, 2, P)
        e = (aa - bb) % P
        c, d = (x3 + z3) % P, (x3 - z3) % P
        da, cb = d * a % P, c * b % P
        x3 = pow(da + cb, 2, P)
        z3 = x1 * pow(da - cb, 2, P) % P
        x2 = aa * bb % P
        z2 = e * (aa + 121665 * e) % P
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")

# --- Ed25519 sign (RFC 8032), референсная арифметика ---
Q = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, Q - 2, Q) % Q
I = pow(2, (Q - 1) // 4, Q)

def _xrecover(y):
    xx = (y * y - 1) * pow(D * y * y + 1, Q - 2, Q) % Q
    x = pow(xx, (Q + 3) // 8, Q)
    if (x * x - xx) % Q != 0:
        x = x * I % Q
    if x % 2 != 0:
        x = Q - x
    return x

_BY = 4 * pow(5, Q - 2, Q) % Q
_B = (_xrecover(_BY), _BY)

def _edwards(p, q):
    x1, y1 = p
    x2, y2 = q
    denom = pow(1 + D * x1 * x2 * y1 * y2, Q - 2, Q)
    denom2 = pow(1 - D * x1 * x2 * y1 * y2, Q - 2, Q)
    return ((x1 * y2 + x2 * y1) * denom % Q, (y1 * y2 + x1 * x2) * denom2 % Q)

def _scalarmult(p, e):
    if e == 0:
        return (0, 1)
    q = _scalarmult(p, e // 2)
    q = _edwards(q, q)
    if e & 1:
        q = _edwards(q, p)
    return q

def _encodeint(y):
    return y.to_bytes(32, "little")

def _encodepoint(p):
    x, y = p
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(sum(bits[i * 8 + j] << j for j in range(8)) for i in range(32))

def ed25519_sign(seed: bytes, msg: bytes) -> bytes:
    h = hashlib.sha512(seed).digest()
    a = 2**254 + sum(2**i * ((h[i // 8] >> (i % 8)) & 1) for i in range(3, 254))
    pub = _encodepoint(_scalarmult(_B, a))
    r = int.from_bytes(hashlib.sha512(h[32:] + msg).digest(), "little") % L
    r_point = _scalarmult(_B, r)
    s = (r + int.from_bytes(
        hashlib.sha512(_encodepoint(r_point) + pub + msg).digest(), "little") * a) % L
    return _encodepoint(r_point) + _encodeint(s), pub

# --- Сообщения: байт-в-байт как build_client_hello и фейк-сервер теста ---
def u16(n):
    return n.to_bytes(2, "big")

def ext(t, body):
    return u16(t) + u16(len(body)) + body

def handshake(t, body):
    return bytes([t]) + len(body).to_bytes(3, "big") + body

CLIENT_RANDOM = bytes([0x10]) * 32
SESSION_ID = bytes([0x20]) * 32
SECRET1 = bytes([0x30]) * 32
SECRET2 = bytes([0x40]) * 32  # после HRR
SERVER_SECRET = bytes([0x50]) * 32
SERVER_RANDOM = bytes([0x60]) * 32
COOKIE = bytes([0xAA]) * 16

def client_hello(secret, cookie=None):
    body = u16(0x0303) + CLIENT_RANDOM + bytes([32]) + SESSION_ID
    body += u16(2) + u16(0x1303) + bytes([1, 0])
    exts = ext(0, u16(1 + 2 + 11) + b"\x00" + u16(11) + b"example.com")
    exts += ext(10, u16(2) + u16(0x001d))
    exts += ext(13, u16(8) + u16(0x0807) + u16(0x0403) + u16(0x0503) + u16(0x0804))
    exts += ext(16, u16(9) + bytes([8]) + b"http/1.1")
    exts += ext(43, bytes([2]) + u16(0x0304))  # vec8 версий
    exts += ext(51, u16(36) + u16(0x001d) + u16(32) + x25519(secret))
    if cookie is not None:
        exts += ext(44, u16(len(cookie)) + cookie)
    body += u16(len(exts)) + exts
    return handshake(1, body)

def server_hello(retry=False):
    random = hashlib.sha256(b"HelloRetryRequest").digest() if retry else SERVER_RANDOM
    body = u16(0x0303) + random + bytes([32]) + SESSION_ID
    body += u16(0x1303) + bytes([0])
    exts = ext(43, u16(0x0304))
    if retry:
        exts += ext(51, u16(0x001d))
        exts += ext(44, u16(len(COOKIE)) + COOKIE)
    else:
        exts += ext(51, u16(0x001d) + u16(32) + x25519(SERVER_SECRET))
    body += u16(len(exts)) + exts
    return handshake(2, body)

def encrypted_extensions():
    exts = ext(16, u16(9) + bytes([8]) + b"http/1.1")
    return handshake(8, u16(len(exts)) + exts)

def certificate(cert_der):
    entry = len(cert_der).to_bytes(3, "big") + cert_der + u16(0)
    return handshake(11, b"\x00" + len(entry).to_bytes(3, "big") + entry)

def cv_signature(seed, transcript_msgs):
    th = hashlib.sha256(b"".join(transcript_msgs)).digest()
    content = b" " * 64 + b"TLS 1.3, server CertificateVerify" + b"\x00" + th
    sig, pub = ed25519_sign(seed, content)
    return sig, pub, content

def main():
    cert_der = open(sys.argv[1], "rb").read()
    key_der = open(sys.argv[2], "rb").read()
    seed = key_der[-32:]  # PKCS#8 Ed25519: seed в конце
    ee, cert = encrypted_extensions(), certificate(cert_der)

    ch1, sh = client_hello(SECRET1), server_hello()
    sig, pub, content = cv_signature(seed, [ch1, sh, ee, cert])

    hrr = server_hello(retry=True)
    synthetic = bytes([254]) + (32).to_bytes(3, "big") + hashlib.sha256(ch1).digest()
    ch2 = client_hello(SECRET2, cookie=COOKIE)
    sig_hrr, _, content_hrr = cv_signature(seed, [synthetic, hrr, ch2, sh, ee, cert])

    print("CERT_DER =", cert_der.hex())
    print("LEAF_PUB =", pub.hex())
    print("CV_SIG =", sig.hex())
    print("CV_SIG_HRR =", sig_hrr.hex())
    open("/tmp/tlsfix/content.bin", "wb").write(content)
    open("/tmp/tlsfix/sig.bin", "wb").write(sig)
    open("/tmp/tlsfix/content_hrr.bin", "wb").write(content_hrr)
    open("/tmp/tlsfix/sig_hrr.bin", "wb").write(sig_hrr)

if __name__ == "__main__":
    main()
