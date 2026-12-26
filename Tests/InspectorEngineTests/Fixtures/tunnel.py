"""What a device does inside a VPN tunnel, with a tiny TCP (RFC 9293), whichever protocol carries its packets."""
import hashlib, random, socket, struct, time


def checksum(d):
    d += bytes(len(d) % 2); n = sum(struct.unpack(f">{len(d) // 2}H", d))
    while n >> 16: n = (n & 0xFFFF) + (n >> 16)
    return ~n & 0xFFFF


def use(ME, transmit, take, loss):
    """Ping, DNS, QUIC and http://203.0.113.5/big; `transmit` sends an IP packet, `take` waits for one or raises socket.timeout."""
    def send(proto, to, body):
        head = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(body), 0, 0, 64, proto, 0) + ME + to
        transmit(head[:10] + struct.pack(">H", checksum(head)) + head[12:] + body)

    def receive():
        p = take()
        p = p[:struct.unpack(">H", p[2:4])[0]]
        assert checksum(p[:20]) == 0 and p[16:20] == ME
        if p[9] != 1: assert checksum(p[12:20] + struct.pack(">HH", p[9], len(p) - 20) + p[20:]) == 0, "transport checksum"
        return p[9], p[12:16], p[20:]

    out = {}
    TARGET = bytes([203, 0, 113, 5])
    ping = b"\x08\0\0\0\0\1\0\1abcd"
    send(1, TARGET, ping[:2] + struct.pack(">H", checksum(ping)) + ping[4:])
    out["ping"] = receive()[2][8:].decode()

    def dns(kind):
        q = b"\x12\x34\1\0\0\1\0\0\0\0\0\0\3web\4test\0" + struct.pack(">HH", kind, 1)
        send(17, bytes([10, 77, 0, 1]), struct.pack(">HHHH", 5000, 53, 8 + len(q), 0) + q)
        return receive()[2][8:]

    out["aaaa"] = struct.unpack(">H", dns(28)[6:8])[0]
    a = dns(1)
    out["a"] = list(a[-4:])
    send(17, TARGET, struct.pack(">HHHH", 5000, 443, 12, 0) + b"quic")
    proto, _, body = receive()
    out["quic"] = [proto, body[0], body[1]]

    # TCP: one request, then everything until the end, with duplicates and holes handled the simple way: acknowledge what is in order.
    seq, ack, got, held = 1000, 0, b"", {}

    def tcp(flags, data=b"", options=b""):
        if random.random() * 100 < loss: return
        t = struct.pack(">HHIIBBHHH", 40000, 80, seq, ack, (5 + len(options) // 4) << 4, flags, 60000, 0, 0) + options + data
        n = checksum(ME + TARGET + struct.pack(">HH", 6, len(t)) + t)
        send(6, TARGET, t[:16] + struct.pack(">H", n) + t[18:])

    request, state, end, sent, start = b"GET /big HTTP/1.1\r\nHost: web.test\r\nConnection: close\r\n\r\n", "syn", None, 0, time.time()
    tcp(2, options=b"\2\4\4\xd8")
    while time.time() - start < 40:
        try: proto, _, t = receive()
        except socket.timeout:
            tcp(2, options=b"\2\4\4\xd8") if state == "syn" else tcp(0x18, request) if state == "sent" else tcp(0x10)
            continue
        if proto != 6: continue
        their, confirmed, offset, flags = *struct.unpack(">II", t[4:12]), t[12] >> 4, t[13]
        assert not flags & 4, "reset"
        if flags & 2:
            if state == "syn": seq, ack, state = 1001, their + 1 & 0xFFFFFFFF, "sent"; tcp(0x18, request)
            continue
        if state == "sent" and confirmed == 1001 + len(request): seq, state = confirmed, "open"
        data = t[offset * 4:]
        if flags & 1: end = their + len(data) & 0xFFFFFFFF
        if data: held[their] = data
        while ack in held: d = held.pop(ack); got += d; ack = ack + len(d) & 0xFFFFFFFF
        if end == ack: break
        if data and state == "open": tcp(0x10)
    ack = ack + 1 & 0xFFFFFFFF
    for _ in range(3): tcp(0x11)
    head, body = got.split(b"\r\n\r\n", 1)
    out.update(status=int(head.split()[1]), size=len(body), sha=hashlib.sha256(body).hexdigest(), finished=end is not None)
    return out
