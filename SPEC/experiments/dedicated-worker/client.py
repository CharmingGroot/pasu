"""A test client that starts the server its configuration file names.

The configuration is the only thing that differs between the shared and the
dedicated path: `{"command": [...]}`. The client code is the same for both,
which is what "no change to the agent" means in this experiment.
"""
import json
import subprocess
import threading


class Client:
    def __init__(self, config_path):
        with open(config_path, encoding="utf-8") as config:
            command = json.load(config)["command"]
        self.process = subprocess.Popen(
            command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1
        )
        self.lock = threading.Lock()
        self.next = 0
        self.order = []  # request identifiers in the order their answers arrived

    def send(self, method, params=None):
        with self.lock:
            self.next += 1
            identifier = self.next
            message = {"jsonrpc": "2.0", "id": identifier, "method": method, "params": params or {}}
            self.process.stdin.write(json.dumps(message) + "\n")
            self.process.stdin.flush()
        return identifier

    def receive(self):
        reply = json.loads(self.process.stdout.readline())
        self.order.append(reply["id"])
        return reply

    def call(self, name, hold_s):
        return self.send("tools/call", {"name": "hold_marker", "arguments": {"name": name, "hold_s": hold_s}})

    def close(self):
        self.process.stdin.close()
        code = self.process.wait(timeout=10)
        self.process.stdout.close()
        return code


def result(reply):
    return json.loads(reply["result"]["content"][0]["text"])
