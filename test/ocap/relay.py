# relay.py <file> <path>: accepts one connection on a free local port, which is
# written to the file, and connects it to the local (unix) socket. Used by
# resume.R.
import os
import selectors
import socket
import sys

server = socket.create_server(("127.0.0.1", 0))
server.settimeout(20)
with open(sys.argv[1] + ".new", "w") as f:
    f.write("%d\n" % server.getsockname()[1])
os.rename(sys.argv[1] + ".new", sys.argv[1])
a = server.accept()[0]
b = socket.socket(socket.AF_UNIX)
try:
    b.connect(sys.argv[2])
except OSError:
    sys.exit(1)
sel = selectors.DefaultSelector()
sel.register(a, selectors.EVENT_READ, b)
sel.register(b, selectors.EVENT_READ, a)
while True:
    for key, _ in sel.select():
        try:
            data = key.fileobj.recv(65536)
            if not data:
                sys.exit(0)
            key.data.sendall(data)
        except OSError:
            sys.exit(0)
