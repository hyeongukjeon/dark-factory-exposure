"""The HTTP server: `python -m app.server`, on 0.0.0.0:$PORT, state under $DATA_DIR."""
import gc
import os
import signal
import sys
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .api import Api


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True
    timeout = 120                       # drop connections left idle

    def log_message(self, format, *args):  # pylint: disable=redefined-builtin
        pass

    def read_body(self) -> bytes:
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            chunks = []
            while True:
                size = int(self.rfile.readline().split(b";")[0], 16)
                if not size:
                    while self.rfile.readline() not in (b"\r\n", b"\n", b""):
                        pass
                    return b"".join(chunks)
                chunks.append(self.rfile.read(size))
                self.rfile.readline()
        length = int(self.headers.get("Content-Length") or 0)
        if length < 0:
            raise ValueError("negative Content-Length")
        return self.rfile.read(length)

    def serve(self):
        try:
            body = self.read_body()
        except ValueError:
            self.close_connection = True
            self.answer(422, b'{"error":{"code":"validation_failed","message":"bad framing"}}')
            return
        try:
            status, payload, *kind = self.server.api.handle(self.command, self.path,
                                                            self.headers, body)
        except Exception:  # pylint: disable=broad-exception-caught
            traceback.print_exc(file=sys.stderr)
            status, payload, kind = 500, b'{"error":{"code":"internal","message":"internal error"}}', []
        self.answer(status, payload, *kind)

    def answer(self, status: int, payload, content_type: str = "application/json"):
        """Status, headers and body in one write."""
        head = [f"HTTP/1.1 {status} {self.responses.get(status, ('',))[0]}",
                f"Date: {self.date_time_string()}"]
        if payload is not None:
            head += [f"Content-Type: {content_type}", f"Content-Length: {len(payload)}"]
        if self.close_connection:
            head.append("Connection: close")
        message = ("\r\n".join(head) + "\r\n\r\n").encode("ascii")
        if payload is not None and self.command != "HEAD":
            message += payload
        self.wfile.write(message)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = serve


class Server(ThreadingHTTPServer):
    request_queue_size = 1024
    daemon_threads = True

    def __init__(self, address, api):
        self.api = api
        super().__init__(address, Handler)

    def handle_error(self, request, client_address):
        if not isinstance(sys.exc_info()[1], (ConnectionError, TimeoutError)):
            super().handle_error(request, client_address)


def main():
    signal.signal(signal.SIGTERM, lambda *_: os._exit(0))
    api = Api(os.environ.get("DATA_DIR", "/data"))
    gc.freeze()                         # what was loaded lives as long as the process
    server = Server(("0.0.0.0", int(os.environ.get("PORT", "8080"))), api)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
