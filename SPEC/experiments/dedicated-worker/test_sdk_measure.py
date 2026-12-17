"""What the official MCP Python SDK does with two calls on one stdio session.

Skipped when the `mcp` package is not installed: the SDK is no dependency of
this repository, and CI does not install it. Run it where the SDK of
`versions.json` is installed:

    python test_sdk_measure.py -v
"""

import asyncio
import importlib.util
import unittest

SDK = importlib.util.find_spec("mcp") is not None


@unittest.skipUnless(SDK, "the mcp package is not installed")
class TwoCallsOnOneSession(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import sdk_measure

        cls.found = asyncio.run(sdk_measure.measure())

    def test_both_calls_are_open_at_once_and_the_fast_one_answers_first(self):
        self.assertTrue(self.found["open_at_once"], self.found)
        self.assertEqual(self.found["answered_in_order"], ["fast", "slow"])

    def test_one_server_process_runs_both_calls(self):
        # So what that process does cannot be given to one of the two calls.
        self.assertTrue(self.found["one_process"], self.found)

    def test_the_server_sees_a_session_counter_and_no_model_call(self):
        first, second = self.found["request_ids"]
        self.assertNotEqual(first, second)
        # Small integers the client counts up within its session. Nothing
        # of the caller reaches the server besides the tool's arguments.
        self.assertTrue(first.isdigit() and second.isdigit(), self.found)
        self.assertEqual(int(second), int(first) + 1)
        for call in self.found["calls"]:
            self.assertEqual(
                sorted(call), ["ended_ns", "label", "pid", "request_id", "sent_ns", "started_ns"]
            )


if __name__ == "__main__":
    unittest.main()
