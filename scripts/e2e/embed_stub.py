"""A deterministic stand-in for Ollama's embedding API, for the memory rollback e2e only.

The memory server embeds every stored memory and every recall query through Ollama
(``POST /api/embeddings``). The e2e tests what a rollback does to recall, not the
quality of the embeddings, so this stub answers with a bag-of-words vector: each
lower-case word adds 1 to one of 768 dimensions (chosen by a SHA-256 of the word),
then the vector is normalised. Texts that share words score close; texts that share
none score near 0. ``GET /api/tags`` names the one model so the server's startup
digest log has something to read; ``/api/generate`` is 404, which the server treats
as "no classifier answer".

Standard library only; listens on 127.0.0.1:11434 in the network namespace it shares with
Qdrant and the memory server (inside its throwaway container).
"""

import hashlib
import json
import math
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DIM = 768
MODEL = "nomic-embed-text:latest"
MAX_BODY = 1 << 20


def embed(text: str) -> list[float]:
    vec = [0.0] * DIM
    for word in re.findall(r"[a-z0-9]+", text.lower()):
        vec[int.from_bytes(hashlib.sha256(word.encode()).digest()[:4], "big") % DIM] += 1.0
    norm = math.sqrt(sum(v * v for v in vec))
    if norm == 0:
        vec[0], norm = 1.0, 1.0  # an empty text still gets a valid, finite vector
    return [v / norm for v in vec]


class Handler(BaseHTTPRequestHandler):
    def _send(self, status: int, doc: dict) -> None:
        body = json.dumps(doc).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802 - http.server's name
        if self.path == "/api/tags":
            self._send(200, {"models": [{"name": MODEL, "model": MODEL, "digest": "0" * 64}]})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802 - http.server's name
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if length < 0:
            self._send(400, {"error": "bad length"})
            return
        if length > MAX_BODY:
            self._send(413, {"error": "too large"})
            return
        try:
            doc = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            self._send(400, {"error": "invalid json"})
            return
        if not isinstance(doc, dict):
            self._send(400, {"error": "expected a json object"})
            return
        if self.path == "/api/embeddings":
            self._send(200, {"embedding": embed(str(doc.get("prompt", "")))})
        elif self.path == "/api/embed":
            inputs = doc.get("input", "")
            inputs = inputs if isinstance(inputs, list) else [inputs]
            self._send(200, {"model": MODEL, "embeddings": [embed(str(i)) for i in inputs]})
        else:
            self._send(404, {"error": "not found"})

    def log_message(self, *args) -> None:
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", 11434), Handler).serve_forever()  # the shared namespace's loopback
