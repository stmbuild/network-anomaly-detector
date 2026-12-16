"""Generate normal web traffic and a TCP port scan on the loopback interface.

Used by demo/run_demo.sh to test the live pipeline end to end:

    127.0.0.3 -> 127.0.0.4   normal HTTP requests every 0.25 s for 11 s
    127.0.0.1 -> 127.0.0.2   connect() scan of ports 1-1024, starting at 4.5 s

Linux treats all of 127.0.0.0/8 as loopback, so the four addresses show up as
separate hosts to the sniffer without any extra setup.
"""
import http.server
import socket
import socketserver
import threading
import time

BODY = b"<html><body>" + b"hello " * 400 + b"</body></html>"


class Page(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(BODY)))
        self.end_headers()
        self.wfile.write(BODY)

    def log_message(self, *args):
        pass


def browse(port, seconds):
    end = time.time() + seconds
    while time.time() < end:
        with socket.create_connection(("127.0.0.4", port), source_address=("127.0.0.3", 0)) as s:
            s.sendall(b"GET / HTTP/1.0\r\nHost: demo\r\n\r\n")
            while s.recv(65536):
                pass
        time.sleep(0.25)


def scan(first, last):
    for port in range(first, last + 1):
        with socket.socket() as s:
            s.settimeout(0.05)
            s.bind(("127.0.0.1", 0))
            s.connect_ex(("127.0.0.2", port))


def main():
    server = socketserver.ThreadingTCPServer(("127.0.0.4", 0), Page)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    browser = threading.Thread(target=browse, args=(server.server_address[1], 11))
    browser.start()
    time.sleep(4.5)   # first window: normal browsing only
    scan(1, 1024)     # second window: port scan
    browser.join()
    server.shutdown()


if __name__ == "__main__":
    main()
