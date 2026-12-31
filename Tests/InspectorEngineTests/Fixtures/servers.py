"""Small HTTP, SMTP, IMAP and POP3 servers for the engine tests. Usage: servers.py cert.pem key.pem; prints the ports as JSON."""
import base64, gzip, hashlib, json, socket, socketserver, ssl, struct, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(sys.argv[1], sys.argv[2])
MESSAGE = b"From: a@example.com\r\nTo: b@example.com\r\nSubject: Stored\r\n\r\nhello\r\n.dot\r\n"
received = []


class HTTP(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a): pass

    def body(self):
        if self.headers.get("Transfer-Encoding") == "chunked":
            out = b""
            while True:
                n = int(self.rfile.readline().strip(), 16)
                out += self.rfile.read(n)
                self.rfile.readline()
                if n == 0: return out
        return self.rfile.read(int(self.headers.get("Content-Length") or 0))

    def answer(self, data, type="application/json", **extra):
        self.send_response(200)
        self.send_header("Content-Type", type)
        for k, v in extra.items(): self.send_header(k.replace("_", "-"), v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD": self.wfile.write(data)

    def do(self):
        if self.path == "/ws": return self.websocket()
        body = self.body()
        if self.path == "/gzip": return self.answer(gzip.compress(b'{"secret":"value"}'), Content_Encoding="gzip")
        if self.path == "/close":
            self.close_connection = True
            return self.answer(b"bye", Connection="close")
        if self.path == "/silent-close":
            self.answer(b"kept?")
            self.close_connection = True
            return
        if self.path == "/big": return self.answer(bytes(i * 7 % 251 for i in range(60000)), "application/octet-stream")
        if self.path == "/received": return self.answer(json.dumps(received).encode())
        if self.path in ("/chunked", "/events"):
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream" if self.path == "/events" else "text/plain")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for i in range(3):
                piece = b"data: %d\n\n" % i
                self.wfile.write(b"%x\r\n%s\r\n" % (len(piece), piece))
                self.wfile.flush()
                if self.path == "/events": time.sleep(0.5)
            return self.wfile.write(b"0\r\n\r\n")
        self.answer(json.dumps({"method": self.command, "path": self.path, "headers": dict(self.headers), "body": body.decode("latin1"),
                                "size": len(body)}).encode())

    def do_CONNECT(self):
        """A proxy: every name leads to this Mac."""
        self.close_connection = True
        there = socket.create_connection(("127.0.0.1", int(self.path.split(":")[1])))
        self.wfile.write(b"HTTP/1.1 200 Yes\r\n\r\n")
        def back():
            try:
                while d := there.recv(65536): self.wfile.write(d)
            except OSError: pass
        threading.Thread(target=back, daemon=True).start()
        while d := self.rfile.read1(65536): there.sendall(d)
        there.close()

    do_GET = do_POST = do_PUT = do_HEAD = do_DELETE = do_PATCH = do

    def websocket(self):
        key = self.headers["Sec-WebSocket-Key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
        self.send_response(101)
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", base64.b64encode(hashlib.sha1(key.encode()).digest()).decode())
        self.end_headers()
        self.close_connection = True
        while True:
            head = self.rfile.read(2)
            if len(head) < 2: return
            n = head[1] & 127
            if n == 126: n = struct.unpack(">H", self.rfile.read(2))[0]
            mask = self.rfile.read(4)
            data = bytes(b ^ mask[i % 4] for i, b in enumerate(self.rfile.read(n)))
            self.wfile.write(bytes([head[0], 126]) + struct.pack(">H", n) + data if n > 125 else bytes([head[0], n]) + data)
            if head[0] & 15 == 8: return


class Lines(socketserver.StreamRequestHandler):
    tls = False

    def setup(self):
        if self.tls: self.request = context.wrap_socket(self.request, server_side=True)
        super().setup()

    def upgrade(self):
        self.wfile.flush()
        self.request = context.wrap_socket(self.request, server_side=True)
        self.rfile, self.wfile = self.request.makefile("rb"), self.request.makefile("wb", 0)

    def say(self, *lines):
        for l in lines: self.wfile.write(l.encode() + b"\r\n")

    def lines(self):
        while line := self.rfile.readline(): yield line  # after an upgrade, from the new stream

    def dotted(self):
        out = b""
        for l in self.lines():
            if l == b".\r\n": return out
            out += l[1:] if l.startswith(b".") else l
        raise ConnectionError("the message was not finished")


class SMTP(Lines):
    def handle(self):
        self.say("220 test ESMTP")
        for line in self.lines():
            command = line.decode().strip().upper()
            if command.startswith("EHLO"):
                self.say("250-test", "250-CHUNKING", "250-AUTH PLAIN LOGIN", *([] if self.tls else ["250-STARTTLS"]), "250 SIZE 1000000")
            elif command == "STARTTLS":
                self.say("220 go")
                self.upgrade()
                self.tls = True
            elif command == "DATA":
                self.say("354 send")
                received.append(self.dotted().decode())
                self.say("250 stored")
            elif command == "QUIT": return self.say("221 bye")
            elif command.startswith("AUTH"): self.say("235 ok")
            else: self.say("250 ok")


class SMTPS(SMTP): tls = True


class IMAP(Lines):
    tls = True

    def handle(self):
        self.say("* OK [CAPABILITY IMAP4REV1 COMPRESS=DEFLATE] ready")
        for line in self.rfile:
            tag, verb, *rest = line.decode().strip().split(" ")
            verb = verb.upper()
            if verb == "CAPABILITY": self.say("* CAPABILITY IMAP4REV1 COMPRESS=DEFLATE")
            elif verb == "SELECT": self.say("* 1 EXISTS")
            elif verb == "FETCH":
                self.wfile.write(b"* 1 FETCH (BODY[] {%d}\r\n" % len(MESSAGE) + MESSAGE + b")\r\n")
            elif verb == "APPEND":
                self.say("+ go")
                received.append(self.rfile.read(int(rest[-1].strip("{}"))).decode())
                self.rfile.readline()
            elif verb == "LOGOUT":
                self.say("* BYE", tag + " OK done")
                return
            self.say(tag + " OK done")


class POP3(Lines):
    tls = True

    def handle(self):
        self.say("+OK ready")
        for line in self.rfile:
            verb = line.decode().strip().upper().split(" ")[0]
            self.say("+OK")
            if verb == "RETR": self.wfile.write(MESSAGE.replace(b"\r\n.", b"\r\n..") + b".\r\n")
            if verb == "QUIT": return


class Talk(Lines):
    """A protocol nobody knows: the server speaks first, SECURE turns to TLS."""
    def handle(self):
        self.say("hello from the server")
        for line in self.lines():
            if line == b"SECURE\r\n":
                self.say("go")
                self.upgrade()
            else: self.wfile.write(b"echo " + line)


class FTP(Lines):
    """Every file is what was stored under its name before. Passive only."""
    files = {}

    def handle(self):
        self.say("220 FTP ready")
        data = None
        for line in self.lines():
            verb, _, name = line.decode().strip().partition(" ")
            if verb in ("EPSV", "PASV"):
                data = socket.create_server(("127.0.0.1", 0))
                port = data.getsockname()[1]
                self.say(f"229 Extended (|||{port}|)" if verb == "EPSV" else f"227 Passive (10,9,8,7,{port >> 8},{port & 255})")
            elif verb in ("STOR", "RETR"):
                self.say("150 go")
                s = data.accept()[0]
                if self.tls: s = context.wrap_socket(s, server_side=True)
                if verb == "RETR": s.sendall(self.files[name])
                else: self.files[name] = b"".join(iter(lambda: s.recv(65536), b""))
                s.close()
                self.say("226 done")
            elif verb == "AUTH":
                self.say("234 go")
                self.upgrade()
                self.tls = True
            elif verb == "QUIT": return self.say("221 bye")
            else: self.say("230 ok")


class Postgres(Lines):
    """The beginning of PostgreSQL: a wish for TLS, one byte as the answer, then TLS."""
    def handle(self):
        assert self.rfile.read(8) == struct.pack(">II", 8, 80877103)
        self.wfile.write(b"S")
        self.upgrade()
        n = struct.unpack(">I", self.rfile.read(4))[0]
        self.wfile.write(b"R" + self.rfile.read(n - 4))


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = allow_reuse_address = True
    def handle_error(self, *a): pass


class Web(ThreadingHTTPServer):
    daemon_threads = True
    def handle_error(self, *a): pass


class SecureWeb(Web):
    def finish_request(self, request, address):
        super().finish_request(context.wrap_socket(request, server_side=True), address)


servers = {"http": Web(("127.0.0.1", 0), HTTP), "https": SecureWeb(("127.0.0.1", 0), HTTP)}
for name, handler in {"smtp": SMTP, "smtps": SMTPS, "imaps": IMAP, "pop3s": POP3, "talk": Talk, "postgres": Postgres, "ftp": FTP}.items(): servers[name] = Server(("127.0.0.1", 0), handler)


class DNS(socketserver.BaseRequestHandler):
    def handle(self):
        q, s = self.request
        s.sendto(q[:2] + b"\x81\x80\0\1\0\1\0\0\0\0" + q[12:] + b"\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4" + bytes([203, 0, 113, 5]), self.client_address)


servers["dns"] = socketserver.ThreadingUDPServer(("127.0.0.1", 0), DNS)
for s in servers.values(): threading.Thread(target=s.serve_forever, daemon=True).start()
print(json.dumps({k: s.server_address[1] for k, s in servers.items()}), flush=True)
sys.stdin.read()  # until the tests close our input
