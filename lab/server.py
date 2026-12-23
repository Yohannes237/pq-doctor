"""TLS server. In single-read mode it has the tldr.fail bug: one read(), then RST."""
import socket, ssl, struct, sys, threading
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("/cert.pem", "/key.pem")
buggy = sys.argv[1] == "single-read"

def handle(s):
    try:
        s.settimeout(5)
        if buggy:
            head = s.recv(65535, socket.MSG_PEEK)
            if len(head) < 5 + int.from_bytes(head[3:5], "big"):
                s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                return
        ctx.wrap_socket(s, server_side=True).close()
    except OSError:
        pass
    finally:
        s.close()

l = socket.create_server(("", 443), backlog=128)
while True:
    threading.Thread(target=handle, args=(l.accept()[0],), daemon=True).start()
