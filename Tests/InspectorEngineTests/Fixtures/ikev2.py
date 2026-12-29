"""An IKEv2 client, written from RFCs 7296, 4303, 5282, 7748 and FIPS 197; independent of the engine's code.
Usage: ikev2.py '<json>' with ike, nat (ports), identity, secret, cipher (gcm or cbc), loss, and do: a list of
use, rekey, rekey-ike, repeat, alive, leave, farewell. Prints JSON."""
import hashlib, hmac, json, os, socket, struct, sys
import tunnel

c = json.loads(sys.argv[1])
GCM = c.get("cipher", "gcm") == "gcm"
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


# AES, with tables for speed.
def xt(a): return (a << 1 ^ (0x11B if a & 0x80 else 0)) & 0xFF
def gm(a, b):
    r = 0
    while b: r ^= a if b & 1 else 0; a = xt(a); b >>= 1
    return r
SBOX = [0x63] * 256
_p = _q = 1
while True:
    _p ^= xt(_p); _q ^= _q << 1; _q ^= _q << 2; _q ^= _q << 4; _q &= 0xFF
    if _q & 0x80: _q ^= 0x09
    rot = lambda v, n: (v << n | v >> 8 - n) & 0xFF
    SBOX[_p] = _q ^ rot(_q, 1) ^ rot(_q, 2) ^ rot(_q, 3) ^ rot(_q, 4) ^ 0x63
    if _p == 1: break
INV = [0] * 256
for _i, _v in enumerate(SBOX): INV[_v] = _i
T = [[int.from_bytes((lambda v: v[-r:] + v[:-r] if r else v)(bytes([gm(SBOX[x], 2), SBOX[x], SBOX[x], gm(SBOX[x], 3)])), "big") for x in range(256)] for r in range(4)]
D = [[gm(x, m) for x in range(256)] for m in (14, 11, 13, 9)]


def expand(key):
    n = len(key) // 4; w = [int.from_bytes(key[4 * i:4 * i + 4], "big") for i in range(n)]; r = 1
    sub = lambda v: int.from_bytes(bytes(SBOX[b] for b in v.to_bytes(4, "big")), "big")
    for i in range(n, 4 * (n + 7)):
        t = w[-1]
        if i % n == 0: t = sub((t << 8 | t >> 24) & 0xFFFFFFFF) ^ r << 24; r = xt(r)
        elif n > 6 and i % n == 4: t = sub(t)
        w.append(w[i - n] ^ t)
    return w


def aes(w, block):
    s = [int.from_bytes(block[4 * i:4 * i + 4], "big") ^ w[i] for i in range(4)]; n = len(w) // 4 - 1
    for r in range(1, n):
        s = [T[0][s[i] >> 24] ^ T[1][s[(i + 1) % 4] >> 16 & 255] ^ T[2][s[(i + 2) % 4] >> 8 & 255] ^ T[3][s[(i + 3) % 4] & 255] ^ w[4 * r + i] for i in range(4)]
    return b"".join((int.from_bytes(bytes([SBOX[s[i] >> 24], SBOX[s[(i + 1) % 4] >> 16 & 255], SBOX[s[(i + 2) % 4] >> 8 & 255], SBOX[s[(i + 3) % 4] & 255]]), "big") ^ w[4 * n + i]).to_bytes(4, "big") for i in range(4))


def unaes(w, block):
    n = len(w) // 4 - 1; key = lambda r: b"".join(v.to_bytes(4, "big") for v in w[4 * r:4 * r + 4])
    s = bytes(a ^ b for a, b in zip(block, key(n)))
    for r in range(n - 1, -1, -1):
        s = bytes(INV[s[(i - 4 * (i % 4)) % 16]] ^ k for i, k in enumerate(key(r)))
        if r: s = bytes(D[0][s[i]] ^ D[1][s[i - i % 4 + (i + 1) % 4]] ^ D[2][s[i - i % 4 + (i + 2) % 4]] ^ D[3][s[i - i % 4 + (i + 3) % 4]] for i in range(16))
    return s


def xor(a, b): return (int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).to_bytes(len(a), "big")


class Cipher:
    """One direction: key material as the RFCs cut it."""
    def __init__(self, key, integrity):
        self.w, self.salt, self.integrity, self.n = expand(key[:32]), key[32:], integrity, 0
        if GCM:
            h = int.from_bytes(aes(self.w, bytes(16)), "big"); self.table = []
            for _ in range(128): self.table.append(h); h = h >> 1 ^ (0xE1 << 120 if h & 1 else 0)
    def tag(self, iv, head, text):
        y = 0; pad = lambda d: d + bytes(-len(d) % 16)
        m = pad(head) + pad(text) + struct.pack(">QQ", 8 * len(head), 8 * len(text))
        for i in range(0, len(m), 16):
            y ^= int.from_bytes(m[i:i + 16], "big"); z = 0
            while y: b = y.bit_length(); z ^= self.table[128 - b]; y ^= 1 << b - 1
            y = z
        return xor(y.to_bytes(16, "big"), aes(self.w, self.salt + iv + b"\0\0\0\1"))
    def ctr(self, iv, text): return xor(text, b"".join(aes(self.w, self.salt + iv + struct.pack(">I", 2 + i)) for i in range((len(text) + 15) // 16))[:len(text)]) if text else b""
    def seal(self, head, text):
        if GCM:
            self.n += 1; iv = struct.pack(">Q", self.n); t = self.ctr(iv, text)
            return iv + t + self.tag(iv, head, t)
        iv = last = os.urandom(16); out = iv
        for i in range(0, len(text), 16): last = aes(self.w, xor(text[i:i + 16], last)); out += last
        return out + hmac.new(self.integrity, head + out, hashlib.sha256).digest()[:16]
    def open(self, head, d):
        if GCM:
            assert self.tag(d[:8], head, d[8:-16]) == d[-16:], "wrong tag"
            return self.ctr(d[:8], d[8:-16])
        assert hmac.new(self.integrity, head + d[:-16], hashlib.sha256).digest()[:16] == d[-16:], "wrong tag"
        return b"".join(xor(unaes(self.w, d[i:i + 16]), d[i - 16:i]) for i in range(16, len(d) - 16, 16))
    def pad(self, n, extra): b = 4 if GCM else 16; return -(n + extra) % b


prf = lambda k, d: hmac.new(k, d, hashlib.sha256).digest()
def plus(k, seed, n):
    out = t = b""; i = 1
    while len(out) < n: t = prf(k, t + seed + bytes([i])); out += t; i += 1
    return out[:n]
KEY, AUTH = (36, 0) if GCM else (32, 32)
def cut(d, *sizes):
    for n in sizes: yield d[:n]; d = d[n:]


def chain(list_): return b"".join(struct.pack(">BBH", list_[i + 1][0] if i + 1 < len(list_) else 0, 0, 4 + len(b)) + b for i, (_, b) in enumerate(list_))
def unchain(kind, d):
    out = []
    while kind: n = struct.unpack(">H", d[2:4])[0]; out.append((kind, d[4:n])); kind, d = d[0], d[n:]
    assert not d; return out
def one(list_, kind):
    found = [b for k, b in list_ if k == kind]
    assert found, f"no payload {kind} in {[(k, b.hex()) for k, b in list_]}"
    return found[0]


def offer(proto, spi, group=None):
    def t(kind, id_, bits=None): return bytes([kind, 0]) + struct.pack(">H", id_) + (struct.pack(">HH", 0x800E, bits) if bits else b"")
    # First what the server cannot do: old things, and a second key agreement (RFC 9370).
    def proposal(n, last, items):
        body = b"".join(struct.pack(">BBH", 3 if i + 1 < len(items) else 0, 0, 4 + len(x)) + x for i, x in enumerate(items))
        return struct.pack(">BBHBBBB", 0 if last else 2, 0, 8 + len(spi) + len(body), n, proto, len(spi), len(items)) + spi + body
    good = [t(1, 20, 256)] if GCM else [t(1, 12, 256), t(3, 12)]
    good += [t(2, 5)] if proto == 1 else [t(5, 0)]
    if group: good += [t(4, 14), t(4, group)]
    return proposal(1, False, [t(1, 3), t(3, 2)] + ([t(2, 2), t(4, 2)] if proto == 1 else [t(5, 0)])) + proposal(2, False, good + [t(6, 36)]) + proposal(3, True, good)


s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2)
out = {}


class IKE:
    def __init__(self, own, their, d, seed_key, nonces):
        self.own, self.their, self.id = own, their, 0
        self.d, ai, ar, ei, er, self.pi, self.pr = cut(plus(d, nonces + own + their, 96 + 2 * AUTH + 2 * KEY), 32, AUTH, AUTH, KEY, KEY, 32, 32)
        self.tx, self.rx = Cipher(ei, ai), Cipher(er, ar)
    def ask(self, exchange, payloads):
        text = chain(payloads); n = self.tx.pad(len(text), 1); text += bytes(n) + bytes([n])
        size = (8 if GCM else 16) + len(text) + 16
        head = self.own + self.their + bytes([46, 0x20, exchange, 8]) + struct.pack(">II", self.id, 32 + size) + bytes([payloads[0][0] if payloads else 0, 0]) + struct.pack(">H", 4 + size)
        self.sent = head + self.tx.seal(head, text)
        s.sendto(bytes(4) + self.sent, ("127.0.0.1", c["nat"]))
        r = self.read(); assert struct.unpack(">I", r[20:24])[0] == self.id and r[19] == 0x20, "not the answer"
        self.id += 1
        return self.decode(r)
    def read(self):
        while True:
            m = s.recv(4096)
            if m[:4] == bytes(4): self.raw = m[4:]; return self.raw
    def decode(self, r):
        assert r[:16] == self.own + self.their and r[16] == 46
        t = self.rx.open(r[:32], r[32:]); t = t[:-1 - t[-1]]
        return unchain(r[28], t)


class ESP:
    def __init__(self, own, reply, d, seed):
        sa = one(reply, 33); assert sa[4] == 3 and sa[5] == 3, "wrong proposal"
        self.own, self.their, self.n = own, sa[8:12], 0
        ei, ai, er, ar = cut(plus(d, seed, 2 * KEY + 2 * AUTH), KEY, AUTH, KEY, AUTH)
        self.tx, self.rx = Cipher(ei, ai), Cipher(er, ar)
    def send(self, p, kind=4):
        self.n += 1; head = self.their + struct.pack(">I", self.n); n = self.tx.pad(len(p), 2)
        self.last = head + self.tx.seal(head, p + bytes(range(1, n + 1)) + bytes([n, kind]))
        s.sendto(self.last, ("127.0.0.1", c["nat"]))
    def take(self, kind=4):
        m = s.recv(4096); assert m[:4] == self.own, "packet for another association"
        t = self.rx.open(m[:8], m[8:]); assert t[-1] == kind
        return t[:-2 - t[-2]]


def agree(): k = os.urandom(32); return k, x25519(k, (9).to_bytes(32, "little"))


spi_i, nonce, (key, public) = os.urandom(8), os.urandom(32), agree()
def init(group, value):
    p = [(33, offer(1, b"", 31)), (34, struct.pack(">HH", group, 0) + value), (40, nonce)]
    body = chain(p); m = spi_i + bytes(8) + bytes([33, 0x20, 34, 8]) + struct.pack(">II", 0, 28 + len(body)) + body
    s.sendto(m, ("127.0.0.1", c["ike"])); r = s.recv(4096)
    assert r[:8] == spi_i and r[18:20] == bytes([34, 0x20])
    return m, r, unchain(r[16], r[28:])
# A group the server does not have: it names the one to use.
_, r, answer = init(14, os.urandom(256))
assert r[8:16] == bytes(8) and one(answer, 41) == struct.pack(">BBHH", 0, 0, 17, 31), "no INVALID_KE_PAYLOAD"
first, r, answer = init(31, public)
again = init(31, public)[1]
out["same"] = again == r
assert sum(b[2:4] in (b"\x40\4", b"\x40\5") for k, b in answer if k == 41) == 2, "no NAT detection"
nonces = nonce + one(answer, 40)
ike = IKE(spi_i, r[8:16], prf(nonces, x25519(key, one(answer, 34)[4:])), None, nonces); ike.id = 1
secret = lambda m, n, sk, who: prf(prf(c["secret"].encode(), b"Key Pad for IKEv2"), m + n + prf(sk, who))
me, you = b"\2\0\0\0" + c["identity"].encode(), b"\2\0\0\0traffic-inspector"
ts = b"\2\0\0\0" + bytes([7, 0, 0, 16, 0, 0, 255, 255]) + bytes(4) + b"\xff" * 4 + bytes([8, 0, 0, 40, 0, 0, 255, 255]) + bytes(16) + b"\xff" * 16
spi = os.urandom(4)
got = ike.ask(35, [(35, me), (36, you), (39, b"\2\0\0\0" + secret(first, nonces[32:], ike.pi, me)), (47, b"\1\0\0\0" + b"\0\1\0\0\0\3\0\0\0\x08\0\0"), (33, offer(3, spi)), (44, ts), (45, ts), (41, struct.pack(">BBH", 0, 0, 16384))])
if any(k == 41 and b[2:4] == b"\0\x18" for k, b in got): print(json.dumps({"refused": True, **out})); sys.exit()
assert one(got, 36) == you and one(got, 39)[4:] == secret(r, nonce, ike.pr, you), "the server does not know the secret"
cp, config = one(got, 47)[4:], {}
while cp: kind, n = struct.unpack(">HH", cp[:4]); config[kind] = cp[4:4 + n]; cp = cp[4 + n:]
address = config[1]; out["address"], out["dns"], out["six"] = list(address), list(config[3]), len(config.get(8, b""))
assert one(got, 44)[12:20] == address * 2 and one(got, 45) == ts, "selectors"
esp = ESP(spi, got, ike.d, nonces)

for step in c["do"]:
    if step == "use": out["use"] = tunnel.use(address, lambda p: esp.send(p), lambda: esp.take(), c.get("loss", 0))
    elif step == "alive": s.settimeout(2); out["alive"] = ike.ask(37, []) == []
    elif step == "repeat":
        # The same question again gets the same answer; the same packet again gets none.
        s.settimeout(2); ike.ask(37, []); before = ike.raw; s.sendto(bytes(4) + ike.sent, ("127.0.0.1", c["nat"])); out["repeated"] = ike.read() == before
        # A router gave the device another port meanwhile: the answer comes to where the question came from.
        moved = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); moved.settimeout(1); moved.sendto(bytes(4) + ike.sent, ("127.0.0.1", c["nat"]))
        try: out["moved"] = moved.recv(4096)[4:] == before
        except socket.timeout: out["moved"] = False; ike.read()
        ping = b"\x08\0\0\0\0\1\0\1abcd"; ping = ping[:2] + struct.pack(">H", tunnel.checksum(ping)) + ping[4:]
        head = struct.pack(">BBHHHBBH", 0x45, 0, 32, 0, 0, 64, 1, 0) + address + bytes([9, 9, 9, 9])
        esp.send(head[:10] + struct.pack(">H", tunnel.checksum(head)) + head[12:] + ping); esp.take()
        s.settimeout(0.3)
        forged = bytearray(esp.last); forged[7] += 1
        for bad in (esp.last, bytes(forged)):
            s.sendto(bad, ("127.0.0.1", c["nat"]))
            try: s.recv(4096); out["replayed"] = True
            except socket.timeout: pass
    elif step == "six":
        s.settimeout(2); to = bytes.fromhex("20010db8000000000000000000000009"); body = b"\x80\0\0\0\0\1\0\1abcd"
        esp.send(struct.pack(">IHBB", 6 << 28, len(body), 58, 64) + config[8][:16] + to + body, 41)
        p = esp.take(41); assert p[8:24] == to and p[24:40] == config[8][:16] and p[40] == 129; out["ping6"] = p[48:].decode()
    elif step == "rekey":
        s.settimeout(2); spi, n, (k, pub), old = os.urandom(4), os.urandom(32), agree(), esp
        got = ike.ask(36, [(41, struct.pack(">BBH", 3, 4, 16393) + old.own), (33, offer(3, spi, 31)), (40, n), (34, struct.pack(">HH", 31, 0) + pub), (44, ts), (45, ts)])
        esp = ESP(spi, got, ike.d, x25519(k, one(got, 34)[4:]) + n + one(got, 40))
        got = ike.ask(37, [(42, bytes([3, 4, 0, 1]) + old.own)])
        out["rekeyed"] = one(got, 42) == bytes([3, 4, 0, 1]) + old.their
    elif step == "rekey-ike":
        s.settimeout(2); own, n, (k, pub), old = os.urandom(8), os.urandom(32), agree(), ike
        got = old.ask(36, [(33, offer(1, own, 31)), (40, n), (34, struct.pack(">HH", 31, 0) + pub)])
        theirs = one(got, 33)[8:16]; seed = n + one(got, 40)
        ike = IKE(own, theirs, prf(old.d, x25519(k, one(got, 34)[4:]) + seed), None, seed)
        assert old.ask(37, [(42, b"\1\0\0\0")]) == []
        out["rekeyed-ike"] = ike.ask(37, []) == []
    elif step == "leave": s.settimeout(2); out["left"] = ike.ask(37, [(42, b"\1\0\0\0")]) == []
    elif step == "farewell":
        # The server ends it.
        print("waiting", flush=True); s.settimeout(20); m = ike.read()
        out["farewell"] = m[18:20] == bytes([37, 0]) and ike.decode(m) == [(42, b"\1\0\0\0")]
print(json.dumps(out))
