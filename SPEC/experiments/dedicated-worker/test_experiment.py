"""What can be shown without privileges or the real SDK.

Two calls are open at once on one connection, answers leave in reverse order,
the shared path runs both in one process and the dedicated path runs each in
its own. Kernel observation, cgroup placement and the guard are not part of
this file: see README.md for what is still to run.
"""
import json
import os
import sys
import tempfile
import unittest

import client as experiment

HERE = os.path.dirname(os.path.abspath(__file__))


def two_calls(mode, records=None):
    """Call A (slow) then B (fast). Return the replies by name and the order."""
    with tempfile.TemporaryDirectory() as directory:
        for name in ("a", "b"):
            with open(os.path.join(directory, f"{name}.marker"), "w", encoding="utf-8") as marker:
                marker.write("synthetic")
        command = [sys.executable, os.path.join(HERE, "server.py"), "--mode", mode, "--directory", directory]
        if records:
            command += ["--records", records]
        config = os.path.join(directory, "server.json")
        with open(config, "w", encoding="utf-8") as out:
            json.dump({"command": command}, out)
        session = experiment.Client(config)
        session.send("initialize")
        session.receive()
        first = session.call("a", 0.6)
        second = session.call("b", 0.05)
        replies = {}
        for _ in range(2):
            reply = session.receive()
            replies[reply["id"]] = experiment.result(reply)
        assert session.close() == 0
        return replies[first], replies[second], session.order[1:], (first, second)


class Concurrency(unittest.TestCase):
    def check(self, mode):
        a, b, order, (first, second) = two_calls(mode)
        # B was sent second and answered first, so both were open at once and
        # the connection did not serialize them.
        self.assertEqual(order, [second, first], mode)
        self.assertGreater(a["held_ns"], 500_000_000)
        self.assertLess(b["held_ns"], a["held_ns"])
        return a, b

    def test_the_shared_server_runs_both_calls_in_one_process(self):
        a, b = self.check("shared")
        self.assertEqual(a["pid"], b["pid"])
        self.assertNotIn("request", a)

    def test_the_dedicated_path_runs_each_call_in_its_own_process(self):
        a, b = self.check("dedicated")
        self.assertNotEqual(a["pid"], b["pid"])
        self.assertNotEqual(a["request"], b["request"])


class BrokerRecords(unittest.TestCase):
    def test_every_worker_has_a_start_and_an_end_under_one_request_key(self):
        with tempfile.TemporaryDirectory() as directory:
            records = os.path.join(directory, "broker.jsonl")
            a, b, _, _ = two_calls("dedicated", records)
            with open(records, encoding="utf-8") as log:
                lines = [json.loads(line) for line in log]
        self.assertEqual(len(lines), 4)
        self.assertEqual({line["version"] for line in lines}, {1})
        self.assertEqual(len({line["session"] for line in lines}), 1)
        by_request = {}
        for line in lines:
            by_request.setdefault(line["request"], []).append(line)
        self.assertEqual(set(by_request), {a["request"], b["request"]})
        for reply in (a, b):
            start, end = sorted(by_request[reply["request"]], key=lambda line: line["at_ns"])
            self.assertEqual((start["kind"], end["kind"]), ("worker_start", "worker_end"))
            # The record names the process that the answer says acted.
            self.assertEqual(start["pid"], reply["pid"])
            self.assertEqual(end["exit"], 0)
        # Nothing the tool was given is stored.
        text = json.dumps(lines)
        self.assertNotIn("marker", text)
        self.assertNotIn("hold_s", text)

    def test_the_request_key_is_not_the_transport_identifier(self):
        a, b, _, (first, second) = two_calls("dedicated")
        for reply, identifier in ((a, first), (b, second)):
            self.assertNotEqual(reply["request"], str(identifier))
            self.assertFalse(reply["request"].endswith(f"-{identifier}"))


class Refusals(unittest.TestCase):
    def test_the_tool_takes_a_marker_name_and_nothing_else(self):
        import worker
        with tempfile.TemporaryDirectory() as directory:
            for name in ("../etc/passwd", "a/b", "", "x" * 33, "a.marker"):
                with self.assertRaises(ValueError, msg=name):
                    worker.run(directory, name, 0)


if __name__ == "__main__":
    unittest.main()
