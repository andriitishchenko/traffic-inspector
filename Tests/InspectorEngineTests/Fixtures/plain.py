"""A plain HTTP server that does what servers should not. Prints its port."""
import socket, sys, threading, time, json
st = {"open":0, "seen":[]}; lock=threading.Lock()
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
            b=f.read(n)
            if p!="/state":
                with lock: st["seen"].append(p)
            if p=="/ws":
                c.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
                while True:
                    d=f.read1(65536)
                    if not d: return
                    c.sendall(d)
            if p=="/silent": c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"); return
            if p=="/both": c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"); continue
            if p=="/latin": c.sendall(b"HTTP/1.1 200 OK\r\nX-Name: caf\xe9\r\nContent-Length: 2\r\n\r\nok"); continue
            if p=="/endless":
                with lock: st["open"]+=1
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 9000000000\r\n\r\n")
                try:
                    while True: c.sendall(b"x"*65536)
                finally:
                    with lock: st["open"]-=1
            if p=="/state": d=json.dumps(st).encode()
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
