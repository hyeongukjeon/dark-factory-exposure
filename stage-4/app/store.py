"""The journal on disk, and the export document made from it (spec §2, §13).

The journal is one JSON record per line: a reset, then every accepted change and every
refusal that has to be remembered. A record is written to the file before it is applied,
and the file is synced before the response is sent.
"""
import base64
import gc
import hashlib
import hmac
import json
import os
import threading
import zlib

from .state import State

FORMAT = "exposure-export-4"
# what earlier services export: stage 3, and stages 1 and 2
THIRD_FORMAT = "exposure-export-3"
FIRST_FORMAT = "exposure-export-1"
# The journal is compressed a piece at a time as it grows, so that an export (held to the 1 s
# limit) only has the last piece left to do.
CHUNK = 1 << 20
# Marks documents this service produced. It has to be the same in every instance.
_SEAL = b"exposure-state-transfer-seal-v1"


class BadDocument(Exception):
    """An import of a document the service did not produce."""


def encode(record: dict) -> bytes:
    return json.dumps(record, separators=(",", ":")).encode("ascii") + b"\n"


def replay(data: bytes) -> State:
    """The state the journal `data` leads to."""
    # Nothing made here is a reference cycle, and collecting while a long history is built
    # costs a quarter of the time an import has.
    collecting = gc.isenabled()
    gc.disable()
    try:
        state = State()
        for line in data.splitlines():
            state.apply(json.loads(line))
        gc.freeze()             # what was built lives on: never worth traversing
        return state
    finally:
        if collecting:
            gc.enable()


class Journal:
    """An append-only file. `append` is called under the caller's state lock; `sync` is not,
    so that requests in flight share one disk sync."""

    def __init__(self, path: str):
        self.fd = os.open(path, os.O_RDWR | os.O_APPEND | os.O_CREAT, 0o600)
        self.size = os.fstat(self.fd).st_size
        self.synced = 0
        self._syncing = threading.Lock()
        self._packed: list = []      # base64 of each compressed whole chunk, in order
        self._packing = threading.Lock()

    def __del__(self):
        os.close(self.fd)

    def append(self, line: bytes) -> int:
        view = memoryview(line)
        try:
            while view:
                view = view[os.write(self.fd, view):]
        except OSError:
            os.ftruncate(self.fd, self.size)   # leave no half record behind
            raise
        self.size += len(line)
        return self.size

    def sync(self, upto: int):
        with self._syncing:
            if self.synced < upto:
                size = self.size
                os.fdatasync(self.fd)
                self.synced = size

    def read(self, start: int, end: int) -> bytes:
        chunks, offset = [], start
        while offset < end:
            chunk = os.pread(self.fd, end - offset, offset)
            if not chunk:
                break
            chunks.append(chunk)
            offset += len(chunk)
        return b"".join(chunks)

    def reuse(self, packed):
        """Take over chunks compressed before, to be spared compressing them again."""
        self._packed = list(packed)

    def pack(self):
        """Compress every whole chunk not yet compressed."""
        if self.size < (len(self._packed) + 1) * CHUNK:
            return
        with self._packing:
            while self.size >= (len(self._packed) + 1) * CHUNK:
                start = len(self._packed) * CHUNK
                self._packed.append(_pack(self.read(start, start + CHUNK)))

    def document(self, size: int) -> bytes:
        """The export document of the first `size` bytes."""
        self.pack()
        pieces = self._packed[:size // CHUNK]
        if size % CHUNK:
            pieces = pieces + [_pack(self.read(size - size % CHUNK, size))]
        return json.dumps({"format": FORMAT, "data": pieces,
                           "mac": _mac(FORMAT, pieces)}).encode("ascii")


def _sync_directory(path: str):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class Store:
    def __init__(self, directory: str):
        os.makedirs(directory, exist_ok=True)
        self.directory = directory
        self.path = os.path.join(directory, "journal")

    def load(self):
        """The state and journal left by the last run."""
        try:
            with open(self.path, "rb") as handle:
                data = handle.read()
        except FileNotFoundError:
            data = b""
        whole = data.rfind(b"\n") + 1
        if whole < len(data):          # a record cut off by a kill: it was never answered
            os.truncate(self.path, whole)
        state = replay(data[:whole])
        journal = Journal(self.path)
        os.fsync(journal.fd)
        _sync_directory(self.directory)
        journal.pack()
        return state, journal

    def replace(self, data: bytes, packed=()) -> Journal:
        """Make `data` the whole journal, atomically and durably. `packed` are the pieces of an
        export document already known to hold the first whole chunks of it."""
        temporary = self.path + ".new"
        with open(temporary, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, self.path)
        _sync_directory(self.directory)
        journal = Journal(self.path)
        journal.synced = journal.size
        journal.reuse(packed)
        journal.pack()
        return journal


def _pack(chunk: bytes) -> str:
    return base64.b64encode(zlib.compress(chunk, 1)).decode("ascii")


def _mac(form: str, pieces: list) -> str:
    mac = hmac.new(_SEAL, digestmod=hashlib.sha256)
    if form != FIRST_FORMAT:        # the first services sealed the pieces alone
        mac.update(form.encode("ascii") + b"\n")
    for piece in pieces:
        mac.update(piece.encode("ascii") + b"\n")
    return mac.hexdigest()


def open_document(body) -> tuple:
    """The journal inside a parsed export document, the document's format, and those of its
    pieces that are whole chunks of the journal."""
    if (not isinstance(body, dict) or set(body) != {"format", "data", "mac"}
            or body["format"] not in (FORMAT, THIRD_FORMAT, FIRST_FORMAT)
            or not isinstance(body["data"], list)
            or not all(isinstance(piece, str) and piece.isascii() for piece in body["data"])
            or not isinstance(body["mac"], str) or not body["mac"].isascii()
            or not hmac.compare_digest(_mac(body["format"], body["data"]), body["mac"])):
        raise BadDocument("not a document this service produced")
    chunks, whole = [], []
    for piece in body["data"]:
        chunk = zlib.decompress(base64.b64decode(piece))
        if len(chunk) == CHUNK and len(whole) == len(chunks):
            whole.append(piece)
        chunks.append(chunk)
    return b"".join(chunks), body["format"], whole
