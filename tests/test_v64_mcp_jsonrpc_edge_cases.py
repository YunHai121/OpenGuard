import unittest

from openguard.mcp_server import handle_jsonrpc_request


class TestMcpJsonRpcEdgeCases(unittest.TestCase):
    def test_non_dict_request_returns_invalid_request_instead_of_crashing(self) -> None:
        resp = handle_jsonrpc_request([])
        self.assertIsNotNone(resp)
        self.assertEqual(resp["error"]["code"], -32600)

        resp_scalar = handle_jsonrpc_request("bad")
        self.assertEqual(resp_scalar["error"]["code"], -32600)

    def test_notifications_without_id_return_none_and_invalid_arguments_return_32602(self) -> None:
        self.assertIsNone(handle_jsonrpc_request({"jsonrpc": "2.0", "method": "initialized"}))
        self.assertIsNone(handle_jsonrpc_request({"jsonrpc": "2.0", "method": "notifications/cancelled"}))

        bad_args = handle_jsonrpc_request(
            {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "ping", "arguments": "bad"}}
        )
        self.assertEqual(bad_args["error"]["code"], -32602)


if __name__ == "__main__":
    unittest.main()
