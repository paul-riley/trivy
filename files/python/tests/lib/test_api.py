import json
import unittest
from unittest.mock import patch, MagicMock
from src.lib.api import call_rest_api


class TestCallRestApi(unittest.TestCase):
    @patch("src.lib.api.http.client.HTTPSConnection")
    def test_call_rest_api_success_json(self, mock_https_connection):
        mock_conn = MagicMock()
        mock_response = MagicMock()
        mock_response.status = 200
        mock_response.read.return_value = json.dumps({"key": "value"}).encode("utf-8")
        mock_conn.getresponse.return_value = mock_response
        mock_https_connection.return_value = mock_conn

        result = call_rest_api("example.com", "/api/test")

        self.assertEqual(result["status"], 200)
        self.assertEqual(result["data"], {"key": "value"})

    @patch("src.lib.api.http.client.HTTPSConnection")
    def test_call_rest_api_success_non_json(self, mock_https_connection):
        mock_conn = MagicMock()
        mock_response = MagicMock()
        mock_response.status = 200
        mock_response.read.return_value = b"plain text response"
        mock_conn.getresponse.return_value = mock_response
        mock_https_connection.return_value = mock_conn

        result = call_rest_api("example.com", "/api/test", isJson=False)

        self.assertEqual(result["status"], 200)
        self.assertEqual(result["data"], b"plain text response")

    @patch("src.lib.api.http.client.HTTPSConnection")
    def test_call_rest_api_failure(self, mock_https_connection):
        mock_conn = MagicMock()
        mock_conn.request.side_effect = Exception("Connection error")
        mock_https_connection.return_value = mock_conn

        result = call_rest_api("example.com", "/api/test")

        self.assertIsNone(result)


if __name__ == "__main__":
    unittest.main()
