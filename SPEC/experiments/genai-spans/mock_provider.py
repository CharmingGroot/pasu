"""A stand-in for a chat completions endpoint: one tool call, then an answer.

Serves on 127.0.0.1 only. Every value it returns is synthetic.
"""
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

CALL_ID = "call_synthetic_1"


def completion(message, finish):
    return {
        "id": "chatcmpl-synthetic",
        "object": "chat.completion",
        "created": 1,
        "model": "synthetic-model",
        "choices": [{"index": 0, "message": message, "finish_reason": finish}],
        "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
    }


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))))
        answered = any(m.get("role") == "tool" for m in body.get("messages", []))
        if answered:
            reply = completion({"role": "assistant", "content": "done"}, "stop")
        else:
            call = {
                "id": CALL_ID,
                "type": "function",
                "function": {
                    "name": "read_file",
                    "arguments": json.dumps({"path": "/srv/records/synthetic.txt"}),
                },
            }
            reply = completion(
                {"role": "assistant", "content": None, "tool_calls": [call]}, "tool_calls"
            )
        data = json.dumps(reply).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    server = HTTPServer(("127.0.0.1", int(sys.argv[1])), Handler)
    server.serve_forever()
