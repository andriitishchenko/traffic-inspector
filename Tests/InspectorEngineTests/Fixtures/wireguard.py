"""A WireGuard client written from the protocol's paper and RFCs 7748, 8439; independent of the engine's code.
Usage: wireguard.py <config file> <loss percent>; uses the tunnel and prints JSON."""
import base64, hashlib, hmac, json, os, socket, struct, sys, time
import tunnel

config = dict(l.split(" = ", 1) for l in open(sys.argv[1]).read().splitlines() if " = " in l)
loss = float(sys.argv[2])
P = 2**255 - 19


def x25519(k, u):
    k = bytearray(k); k[0] &= 248; k[31] = k[31] & 127 | 64
    k, x1 = int.from_bytes(k, "little"), int.from_bytes(u, "little") & (2**255 - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in reversed(range(255)):
        b = k >> t & 1
        if swap ^ b: x2, x3, z2, z3 = x3, x2, z3, z2
        swap = b
        a, b2 = (x2 + z2) % P, (x2 - z2) % P
        aa, bb = a * a % P, b2 * b2 % P
        e = (aa - bb) % P
        da, cb = (x3 - z3) * a % P, (x3 + z3) * b2 % P
        x3, z3 = pow(da + cb, 2, P), x1 * pow(da - cb, 2, P) % P
        x2, z2 = aa * bb % P, e * (aa + 121665 * e) % P
    if swap: x2, z2 = x3, z3
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")


def block(key, counter, nonce):
    s = list(struct.unpack("<16I", b"expand 32-byte k" + key + struct.pack("<I", counter) + nonce)); w = s[:]; M = 0xFFFFFFFF
    def q(a, b, c, d):
        w[a] = w[a] + w[b] & M; x = w[d] ^ w[a]; w[d] = (x << 16 | x >> 16) & M
        w[c] = w[c] + w[d] & M; x = w[b] ^ w[c]; w[b] = (x << 12 | x >> 20) & M
        w[a] = w[a] + w[b] & M; x = w[d] ^ w[a]; w[d] = (x << 8 | x >> 24) & M
        w[c] = w[c] + w[d] & M; x = w[b] ^ w[c]; w[b] = (x << 7 | x >> 25) & M
    for _ in range(10):
        q(0, 4, 8, 12); q(1, 5, 9, 13); q(2, 6, 10, 14); q(3, 7, 11, 15); q(0, 5, 10, 15); q(1, 6, 11, 12); q(2, 7, 8, 13); q(3, 4, 9, 14)
    return struct.pack("<16I", *[(a + b) & M for a, b in zip(w, s)])


def xor(key, nonce, data):
    stream = b"".join(block(key, 1 + i, nonce) for i in range((len(data) + 63) // 64))[:len(data)]
    return (int.from_bytes(data, "little") ^ int.from_bytes(stream, "little")).to_bytes(len(data), "little")


def tag(key, nonce, text, extra):
    k = block(key, 0, nonce)[:32]
    r, s, a = int.from_bytes(k[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF, int.from_bytes(k[16:], "little"), 0
    pad = lambda d: d + bytes(-len(d) % 16)
    m = pad(extra) + pad(text) + struct.pack("<QQ", len(extra), len(text))
    for i in range(0, len(m), 16): a = (a + int.from_bytes(m[i:i + 16] + b"\1", "little")) * r % (2**130 - 5)
    return ((a + s) % 2**128).to_bytes(16, "little")


def seal(key, n, text, extra=b""):
    nonce = struct.pack("<IQ", 0, n); c = xor(key, nonce, text)
    return c + tag(key, nonce, c, extra)


def unseal(key, n, data, extra=b""):
    nonce = struct.pack("<IQ", 0, n)
    assert tag(key, nonce, data[:-16], extra) == data[-16:], "wrong tag"
    return xor(key, nonce, data[:-16])


H = lambda *d: hashlib.blake2s(b"".join(d)).digest()
def kdf(key, data, n):
    t, out = hmac.new(key, data, hashlib.blake2s).digest(), [b""]
    for i in range(n): out.append(hmac.new(t, out[-1] + bytes([i + 1]), hashlib.blake2s).digest())
    return out[1:]


own, server, psk = (base64.b64decode(config[k]) for k in ("PrivateKey", "PublicKey", "PresharedKey"))
base = (9).to_bytes(32, "little")
own_public, e = x25519(own, base), os.urandom(32)
e_public = x25519(e, base)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.connect(("127.0.0.1", int(config["Endpoint"].rsplit(":", 1)[1])))
s.settimeout(0.3)

c = H(b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s")
h = H(H(c, b"WireGuard v1 zx2c4 Jason@zx2c4.com"), server)
c, h = kdf(c, e_public, 1)[0], H(h, e_public)
c, k = kdf(c, x25519(e, server), 2)
static = seal(k, 0, own_public, h); h = H(h, static)
c, k = kdf(c, x25519(own, server), 2)
stamp = seal(k, 0, struct.pack(">QI", 2**62 + 10 + int(time.time()), 0), h); h = H(h, stamp)
m = struct.pack("<II", 1, 77) + e_public + static + stamp
m += hashlib.blake2s(m, key=H(b"mac1----", server), digest_size=16).digest() + bytes(16)
s.send(m)
r = s.recv(2048)
assert r[0] == 2 and len(r) == 92 and struct.unpack("<I", r[8:12])[0] == 77
assert hashlib.blake2s(r[:60], key=H(b"mac1----", own_public), digest_size=16).digest() == r[60:76]
peer_index, r_public = r[4:8], r[12:44]
c, h = kdf(c, r_public, 1)[0], H(h, r_public)
c = kdf(c, x25519(e, r_public), 1)[0]
c = kdf(c, x25519(own, r_public), 1)[0]
c, t, k = kdf(c, psk, 3); h = H(h, t)
assert unseal(k, 0, r[44:60], h) == b""
tx, rx = kdf(c, b"", 2)
counter = 0


def transmit(p):
    global counter
    s.send(b"\4\0\0\0" + peer_index + struct.pack("<Q", counter) + seal(tx, counter, p + bytes(-len(p) % 16)))
    counter += 1


def take():
    m = s.recv(2048)
    return unseal(rx, struct.unpack("<Q", m[8:16])[0], m[16:])


if __name__ == "__main__": print(json.dumps(tunnel.use(bytes([10, 77, 0, 2]), transmit, take, loss)))
