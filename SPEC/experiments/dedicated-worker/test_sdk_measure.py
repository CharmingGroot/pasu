"""What the official MCP Python SDK does with two calls on one stdio session.

Skipped when the `mcp` package is not installed: the SDK is no dependency of
this repository, and CI does not install it. Run it where the SDK of
`versions.json` is installed:

    python test_sdk_measure.py -v
"""

import asyncio
import importlib.util
import json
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

    def test_the_server_sees_a_number_of_the_session_and_no_model_call(self):
        first, second = self.found["request_ids"]
        self.assertNotEqual(first, second)
        # Numbers the client gives within its session. That these two follow
        # each other is what this run observed, and no property to rely on:
        # with other messages in between they do not.
        self.assertTrue(first.isdigit() and second.isdigit(), self.found)

    def test_by_default_nothing_the_caller_chose_reaches_the_server(self):
        import sdk_measure

        for keys in self.found["meta_keys"]:
            self.assertNotIn(sdk_measure.PROBE, keys)
            # What is there is the SDK's own, under the protocol's prefix.
            self.assertTrue(all(key.startswith("io.modelcontextprotocol/") for key in keys), keys)


@unittest.skipUnless(SDK, "the mcp package is not installed")
class MetadataTheCallerAdds(unittest.TestCase):
    """The control for the default: a caller can add request metadata, and
    it arrives. So "nothing arrives" holds for the default call only."""

    @classmethod
    def setUpClass(cls):
        import sdk_measure

        cls.probe = sdk_measure.PROBE
        cls.found = asyncio.run(sdk_measure.measure({cls.probe: "synthetic"}))

    def test_a_key_the_caller_added_arrives_with_both_calls(self):
        for keys in self.found["meta_keys"]:
            self.assertIn(self.probe, keys)

    def test_only_its_name_is_carried_on(self):
        # The value is the caller's claim. The server reports the key's
        # name and the measurement holds no value of it.
        self.assertNotIn("synthetic", json.dumps(self.found))

    def test_the_calls_are_otherwise_as_by_default(self):
        self.assertTrue(self.found["open_at_once"] and self.found["one_process"])
        self.assertEqual(self.found["answered_in_order"], ["fast", "slow"])


if __name__ == "__main__":
    unittest.main()
