"""A device whose new handshakes are never answered, as far as it can tell: it goes on with the session it has."""
from wireguard import *

def ping():
    b = b"\x08\0\0\0\0\1\0\1abcd"; b = b[:2] + struct.pack(">H", tunnel.checksum(b)) + b[4:]
    transmit(struct.pack(">BBHHHBBH", 0x45, 0, 32, 0, 0, 64, 1, 0) + bytes([10, 77, 0, 2]) + bytes([9, 9, 9, 9]) + b)
    try: m = s.recv(2048)
    except socket.timeout: return "no answer at all"
    if struct.unpack("<I", m[4:8])[0] != 77: return "answer in a session the device does not have"
    try: return "ok" if unseal(rx, struct.unpack("<Q", m[8:16])[0], m[16:])[28:32] == b"abcd" else "?"
    except AssertionError: return "undecipherable"
results = [ping()]
for n in (1, 2):
    e = os.urandom(32); e_public = x25519(e, base); T = 2**62 + 10 + int(time.time()) + n
    c = H(b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s")
    h = H(H(c, b"WireGuard v1 zx2c4 Jason@zx2c4.com"), server)
    c, h = kdf(c, e_public, 1)[0], H(h, e_public)
    c, k = kdf(c, x25519(e, server), 2)
    static = seal(k, 0, own_public, h); h = H(h, static)
    c, k = kdf(c, x25519(own, server), 2)
    stamp = seal(k, 0, struct.pack(">QI", T, 0), h); h = H(h, stamp)
    m = struct.pack("<II", 1, 77 + n) + e_public + static + stamp
    m += hashlib.blake2s(m, key=H(b"mac1----", server), digest_size=16).digest() + bytes(16)

    s.send(m); r = s.recv(2048); assert r[0] == 2   # this answer is "lost"
    results.append(ping())
print(json.dumps(results))
