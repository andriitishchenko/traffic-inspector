"""A plain HTTP server that does what servers should not. Prints its port."""
import socket, sys, threading, time, json, gzip
st = {"open":0, "late":0, "seen":[]}; lock=threading.Lock()
def head(f):
    out=[]
    while True:
        l=f.readline()
        if not l: return None
        if l==b"\r\n":
            if out: return out
            continue
        out.append(l)
def serve(c):
    f=c.makefile("rb")
    try:
        while True:
            h=head(f)
            if h is None: return
            m,p,_=h[0].split(b" ",2); p=p.decode("latin1")
            n=0
            for l in h:
                if l.lower().startswith(b"content-length:"): n=int(l.split(b":")[1])
            # A proxy that wants to know who asks; every name leads to this Mac.
            if m==b"CONNECT":
                if not any(l.lower().startswith(b"proxy-authorization:") for l in h):
                    c.sendall(b"HTTP/1.1 407 Who?\r\nContent-Length: 0\r\n\r\n"); continue
                with lock: st["seen"].append(p)
                t=socket.create_connection(("127.0.0.1",int(p.split(":")[1])))
                c.sendall(b"HTTP/1.1 200 Yes\r\n\r\n")
                def back():
                    try:
                        while d:=t.recv(65536): c.sendall(d)
                        c.shutdown(1)
                    except OSError: pass
                threading.Thread(target=back,daemon=True).start()
                while d:=f.read1(65536): t.sendall(d)
                t.close(); return
            # Answers, and only then takes the body.
            if p=="/answer-first":
                if any(l.lower().startswith(b"expect:") for l in h): c.sendall(b"HTTP/1.1 100 Continue\r\n\r\n"); time.sleep(.2)
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"); got=0
                while got<n and (d:=f.read1(min(65536,n-got))):
                    got+=len(d)
                    with lock: st["late"]=got
                if got<n: return
                continue
            # No answer; until the other side hangs up.
            if p=="/waits":
                with lock: st["open"]+=1
                f.read()
                with lock: st["open"]-=1
                return
            if p=="/early": c.sendall(b"HTTP/1.1 413 No\r\nContent-Length: 2\r\n\r\nno")
            # The bytes in the path, a pause at each dash. Those of "now" are sent before the body is read, which it never is.
            now=p.startswith("/now/")
            if now or p.startswith("/raw/"):
                if not now: f.read(n)
                for i,part in enumerate(p[5:].split("-")):
                    if i: time.sleep(.3)
                    c.sendall(bytes.fromhex(part))
                if now: time.sleep(30); return
                continue
            b=f.read(n)
            # In chunks: as it came, with the trailers.
            if any(l.lower().startswith(b"transfer-encoding:") for l in h):
                while True:
                    l=f.readline(); b+=l; size=int(l,16)
                    if size: b+=f.read(size+2); continue
                    while l!=b"\r\n": l=f.readline(); b+=l
                    break
            if p=="/early": continue
            if p!="/state":
                with lock: st["seen"].append(p)
            if p=="/ws":
                c.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
                while True:
                    d=f.read1(65536)
                    if not d: return
                    c.sendall(d)
            if p=="/tcp":
                c.sendall(b"HTTP/1.1 101 UPGRADED\r\nUpgrade: tcp\r\nConnection: Upgrade\r\n\r\n"); d=f.read(); time.sleep(.2); c.sendall(d+b" bye"); return
            if p=="/silent": c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"); return
            if p=="/silent-late": c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"); time.sleep(.1); return
            if p=="/cut": c.sendall(b"HTTP/1.1 200 OK\r\nContent-Le"); return
            if p=="/gzip": z=gzip.compress(b"plain words"); c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n"%len(z)+z); continue
            if p=="/both": c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"); continue
            if p=="/latin": c.sendall(b"HTTP/1.1 200 OK\r\nX-Name: caf\xe9\r\nContent-Length: 2\r\n\r\nok"); continue
            if p=="/endless":
                with lock: st["open"]+=1
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 9000000000\r\n\r\n")
                try:
                    while True: c.sendall(b"x"*65536)
                finally:
                    with lock: st["open"]-=1
            if p=="/head": d=b"".join(h).replace(b"\r\n",b"|")
            elif p=="/asked": d=b"".join(h)+b"\r\n!"
            elif p=="/state": d=json.dumps(st).encode()
            else: d=(m+b" "+p.encode()+b" "+b).strip()
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n"%len(d)+(b"" if m==b"HEAD" else d))
    except OSError: pass
    finally:
        try: c.shutdown(2)
        except OSError: pass
        c.close()
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(("127.0.0.1",0)); s.listen(50)
print(s.getsockname()[1],flush=True)
while True:
    c,_=s.accept(); threading.Thread(target=serve,args=(c,),daemon=True).start()
