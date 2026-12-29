"""Clients of the engine tests, all going through its proxy. Usage: clients.py <what> <proxy port> <CA file>; prints JSON."""
import imaplib, json, os, poplib, smtplib, socket, ssl, struct, sys, time

what, proxy, ca = sys.argv[1], int(sys.argv[2]), sys.argv[3]
context = ssl.create_default_context(cafile=ca)
MESSAGE = "From: me@example.com\r\nTo: you@example.com\r\nSubject: Secret plan\r\n\r\nThe plan\r\n.starts with a dot\r\n"


def connect(host, port):
    s = socket.create_connection(("127.0.0.1", proxy), timeout=15)
    s.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode())
    head = b""
    while not head.endswith(b"\r\n\r\n"): head += s.recv(1)
    assert b" 200 " in head, head
    return s


def tls(host, port): return context.wrap_socket(connect(host, port), server_hostname=host)


class SMTP(smtplib.SMTP):
    def _get_socket(self, host, port, timeout): return connect(host, port)


class SMTPS(smtplib.SMTP_SSL):
    def _get_socket(self, host, port, timeout): return tls(host, port)


class IMAP(imaplib.IMAP4_SSL):
    def _create_socket(self, timeout=None): return tls(self.host, self.port)


class POP3(poplib.POP3_SSL):
    def _create_socket(self, timeout): return tls(self.host, self.port)


def send(s):
    s.login("me@example.com", "password")
    try: return {"refused": s.sendmail("me@example.com", ["you@example.com"], MESSAGE)}
    except smtplib.SMTPDataError as e: return {"code": e.smtp_code, "text": e.smtp_error.decode()}


if what == "smtps": out = send(SMTPS("mail.test", 465, context=context))
elif what == "smtp":
    s = SMTP("mail.test", 587)
    s.starttls(context=context)
    out = send(s)
elif what == "imap":
    m = IMAP("mail.test", 993)
    m.login("me@example.com", "password")
    m.select()
    text = m.fetch("1", "(BODY[])")[1][0][1].decode()
    out = {"append": m.append("Drafts", None, None, MESSAGE.encode()), "fetched": text, "capabilities": m.capabilities}
    out["append"] = [out["append"][0], out["append"][1][0].decode()]
    out["noop"] = m.noop()[0]
    m.logout()
elif what == "pop3":
    p = POP3("mail.test", 995)
    p.user("me@example.com")
    p.pass_("password")
    out = {"lines": [l.decode() for l in p.retr(1)[1]]}
    p.quit()
elif what == "ws":
    s = tls("web.test", 443)
    s.sendall(b"GET /ws HTTP/1.1\r\nHost: web.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
              b"Sec-WebSocket-Extensions: permessage-deflate\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
    f = s.makefile("rb")
    status = f.readline().decode()
    while f.readline() != b"\r\n": pass

    def frame(op, data):
        mask = os.urandom(4)
        size = bytes([128 | len(data)]) if len(data) < 126 else bytes([254]) + struct.pack(">H", len(data))
        s.sendall(bytes([128 | op]) + size + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def read():
        head = f.read(2)
        n = head[1] & 127
        if n == 126: n = struct.unpack(">H", f.read(2))[0]
        return f.read(n).decode()

    frame(1, b"hello")
    first = read()
    frame(1, b"x" * 1000)
    second = read()
    frame(8, b"")
    read()
    out = {"status": status, "first": first, "second": len(second)}
elif what == "events":
    s = tls("web.test", 443)
    s.sendall(b"GET /events HTTP/1.1\r\nHost: web.test\r\n\r\n")
    f, times, start = s.makefile("rb"), [], time.time()
    for line in f:
        if line.startswith(b"data:"): times.append(time.time() - start)
        if line == b"0\r\n": break
    out = {"times": times}
elif what == "raw":  # neither TLS nor HTTP
    s = connect("raw.test", 7000)
    s.sendall(b"\x01\x02\x03binary")
    out = {"got": s.recv(100).decode("latin1")}
elif what == "talk":  # the server speaks first; TLS begins in the middle
    s = connect("talk.test", 7001)
    f = s.makefile("rb")
    lines = [f.readline()]
    s.sendall(b"plain words\r\n")
    lines.append(f.readline())
    s.sendall(b"SECURE\r\n")
    lines.append(f.readline())
    s = context.wrap_socket(s, server_hostname="talk.test")
    f = s.makefile("rb")
    s.sendall(b"secret words\r\n")
    lines.append(f.readline())
    s.close()
    out = {"lines": [l.decode().strip() for l in lines]}
elif what in ("postgres", "postgres-refusing"):
    if what == "postgres-refusing":  # does not trust the inspector: fails once, then gets the server's own certificate
        context = ssl.create_default_context()
        s = connect("pg.test", 5432)
        s.sendall(struct.pack(">II", 8, 80877103))
        assert s.recv(1) == b"S"
        try: context.wrap_socket(s, server_hostname="pg.test"); raise SystemExit("trusted")
        except ssl.SSLError: pass
        time.sleep(0.5)
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    s = connect("pg.test", 5432)
    s.sendall(struct.pack(">II", 8, 80877103))
    assert s.recv(1) == b"S"
    s = context.wrap_socket(s, server_hostname="pg.test")
    s.sendall(struct.pack(">II", 17, 196608) + b"user\0me\0\0")
    out = {"got": s.recv(100).decode("latin1")}
    out["issuer"] = b"Test servers" in s.getpeercert(True)
elif what in ("ftp", "ftps"):  # files that begin like other protocols; the server's address in the answer is a wrong one
    import ftplib, io

    class FTP(ftplib.FTP):
        def connect(self):
            self.sock = connect("ftp.test", 21)
            self.af, self.file = self.sock.family, self.sock.makefile("r", encoding=self.encoding)
            self.welcome = self.getresp()

        def ntransfercmd(self, cmd, rest=None):
            s = connect("127.0.0.1", self.makepasv()[1])
            self.sendcmd(cmd)
            return (context.wrap_socket(s, server_hostname="ftp.test") if what == "ftps" else s), None

    out, f, started = {}, FTP(), time.time()
    f.connect()
    if what == "ftps":
        f.sendcmd("AUTH TLS")
        f.sock = context.wrap_socket(f.sock, server_hostname="ftp.test")
        f.file = f.sock.makefile("r", encoding=f.encoding)
    f.login("me", "password")
    for passive in (0, 1):
        f.af = socket.AF_INET6 if passive else socket.AF_INET
        for i, text in enumerate(["REPORT of the year\r\n\r\nall well\r\n", "GET / HTTP/1.1\r\nHost: x\r\n\r\n", "+OK POP3 log\r\nmore\r\n", "220 SMTP\r\n", ""]):
            got = io.BytesIO()
            f.storbinary(f"STOR {passive}{i}.txt", io.BytesIO(text.encode()))
            f.retrbinary(f"RETR {passive}{i}.txt", got.write)
            out[f"{passive}{i}"] = got.getvalue() == text.encode()
    f.quit()
    out["seconds"] = time.time() - started
elif what == "smtps-587":  # TLS from the start on a port for STARTTLS
    s = SMTPS("mail.test", 25, context=context)
    out = send(s)
elif what == "odd-smtp":  # mail on a port that is not known for it
    s = SMTP("mail.test", 2600)
    s.starttls(context=context)
    out = send(s)
elif what == "keepalive":  # the server closes a kept connection without saying so
    s = tls("web.test", 443)
    f, statuses = s.makefile("rb"), []
    for path in ("/silent-close", "/echo", "/echo"):
        s.sendall(f"GET {path} HTTP/1.1\r\nHost: web.test\r\n\r\n".encode())
        statuses.append(int(f.readline().split()[1]))
        n = 0
        while (l := f.readline()) != b"\r\n":
            if l.lower().startswith(b"content-length:"): n = int(l.split(b":")[1])
        f.read(n)
        time.sleep(0.2)
    out = {"statuses": statuses}
elif what == "socks":
    s = socket.create_connection(("127.0.0.1", proxy), timeout=15)
    s.sendall(b"\x05\x01\x00")
    assert s.recv(2) == b"\x05\x00"
    s.sendall(b"\x05\x01\x00\x03\x08web.test" + struct.pack(">H", 443))
    assert s.recv(10)[1] == 0
    s = context.wrap_socket(s, server_hostname="web.test")
    s.sendall(b"GET /socks HTTP/1.1\r\nHost: web.test\r\nConnection: close\r\n\r\n")
    out = {"status": s.makefile("rb").readline().decode()}
print(json.dumps(out, default=lambda x: x.decode() if isinstance(x, bytes) else str(x)))
