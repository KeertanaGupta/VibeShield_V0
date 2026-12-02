"""VibeShield sandbox stand-in for Ollama (D-043). Standard library only.

Target apps that call a local LLM can start and be tested offline: this answers the common
Ollama endpoints (and the OpenAI-compatible /v1 ones) with fixed, harmless replies on
127.0.0.1:11434. It runs no model, makes no network calls and stores nothing.
"""

import hashlib
import json
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TEXT = "This is a VibeShield sandbox stand-in for Ollama; no model is loaded."
MODELS = ["llama3:latest", "llama3.1:latest", "llama3.2:latest", "mistral:latest",
          "qwen3:8b", "qwen2.5:latest", "gemma3:latest", "phi3:latest", "nomic-embed-text:latest"]


def vector(text: str, size: int = 768) -> list[float]:
    seed = hashlib.sha256(text.encode()).digest()
    return [((seed[i % 32] + i) % 200 - 100) / 100 for i in range(size)]


def reply_text(body: dict) -> str:
    return "{}" if body.get("format") == "json" or isinstance(body.get("format"), dict) else TEXT


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):  # keep the app's logs clean
        pass

    def _send(self, status: int, payload, content_type: str = "application/json") -> None:
        if isinstance(payload, (dict, list)):
            raw = json.dumps(payload).encode()
        else:
            raw = payload.encode() if isinstance(payload, str) else payload
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _body(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        try:
            return json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            return {}

    def do_HEAD(self):
        self._send(200, "")

    def do_GET(self):
        path = self.path.split("?", 1)[0].rstrip("/")
        if path in ("", "/"):
            self._send(200, "Ollama is running", "text/plain")
        elif path == "/api/tags":
            self._send(200, {"models": [{"name": m, "model": m, "size": 0} for m in MODELS]})
        elif path == "/api/version":
            self._send(200, {"version": "0.0.0-vibeshield-stub"})
        elif path == "/api/ps":
            self._send(200, {"models": []})
        elif path == "/v1/models":
            self._send(200, {"object": "list", "data": [{"id": m, "object": "model"} for m in MODELS]})
        else:
            self._send(404, {"error": "not found"})

    def do_DELETE(self):
        self._send(200, {})

    def do_POST(self):
        path = self.path.split("?", 1)[0].rstrip("/")
        body = self._body()
        model = body.get("model") or MODELS[0]
        now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        stream = body.get("stream", True) is not False
        text = reply_text(body)
        if path == "/api/generate":
            final = {"model": model, "created_at": now, "response": text, "done": True,
                     "done_reason": "stop", "eval_count": 1, "prompt_eval_count": 1}
            self._ndjson_or_json(stream, [{**final, "done": False}, {**final, "response": ""}],
                                 final)
        elif path == "/api/chat":
            message = {"role": "assistant", "content": text}
            final = {"model": model, "created_at": now, "message": message, "done": True,
                     "done_reason": "stop", "eval_count": 1, "prompt_eval_count": 1}
            chunks = [{**final, "done": False},
                      {**final, "message": {"role": "assistant", "content": ""}}]
            self._ndjson_or_json(stream, chunks, final)
        elif path == "/api/embeddings":
            self._send(200, {"embedding": vector(str(body.get("prompt", "")))})
        elif path == "/api/embed":
            inputs = body.get("input", "")
            inputs = inputs if isinstance(inputs, list) else [inputs]
            self._send(200, {"model": model, "embeddings": [vector(str(i)) for i in inputs]})
        elif path in ("/api/pull", "/api/push", "/api/create", "/api/copy"):
            self._send(200, {"status": "success"})
        elif path == "/api/show":
            self._send(200, {"modelfile": "", "parameters": "", "template": "",
                             "details": {"family": "stub"}, "model_info": {}})
        elif path == "/v1/chat/completions":
            self._send(200, {
                "id": "chatcmpl-vibeshield", "object": "chat.completion", "created": 0,
                "model": model, "choices": [{"index": 0, "finish_reason": "stop",
                                              "message": {"role": "assistant", "content": text}}],
                "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}})
        elif path == "/v1/completions":
            self._send(200, {"id": "cmpl-vibeshield", "object": "text_completion", "model": model,
                             "choices": [{"index": 0, "text": text, "finish_reason": "stop"}]})
        elif path == "/v1/embeddings":
            inputs = body.get("input", "")
            inputs = inputs if isinstance(inputs, list) else [inputs]
            self._send(200, {"object": "list", "model": model, "data": [
                {"object": "embedding", "index": i, "embedding": vector(str(x))}
                for i, x in enumerate(inputs)]})
        else:
            self._send(404, {"error": "not found"})

    def _ndjson_or_json(self, stream: bool, chunks: list[dict], final: dict) -> None:
        if stream:
            raw = "".join(json.dumps(c) + "\n" for c in chunks)
            self._send(200, raw, "application/x-ndjson")
        else:
            self._send(200, final)


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 11434
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
