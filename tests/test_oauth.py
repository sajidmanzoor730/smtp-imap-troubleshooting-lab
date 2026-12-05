import io
import json
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request

from maillab.oauth import OAuthTokenError, _RejectRedirects, refresh_access_token, urlopen


class _Response:
    def __init__(self, payload):
        self.payload = json.dumps(payload).encode()

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self):
        return self.payload


class OAuthRefreshTests(unittest.TestCase):
    @patch("maillab.oauth.urlopen")
    def test_refresh_token_exchange(self, urlopen):
        urlopen.return_value = _Response({"access_token": "fresh-token", "expires_in": 3600})
        token = refresh_access_token(
            "https://oauth.example.test/token", "client-id", "refresh-secret",
            "client-secret", "mail.scope",
        )
        self.assertEqual(token, "fresh-token")
        request = urlopen.call_args.args[0]
        body = request.data.decode()
        self.assertIn("grant_type=refresh_token", body)
        self.assertIn("refresh_token=refresh-secret", body)
        self.assertIn("client_secret=client-secret", body)
        self.assertNotIn("refresh-secret", repr(request.headers))

    @patch("maillab.oauth.urlopen")
    def test_http_error_closes_response_and_hides_body(self, urlopen):
        for status in (301, 302, 303, 307, 308, 400, 401, 429, 503):
            with self.subTest(status=status):
                body = io.BytesIO(b"provider-private-token")
                urlopen.side_effect = HTTPError(
                    "https://oauth.example.test/token", status,
                    "provider-private-reason", {}, body,
                )
                with self.assertRaises(OAuthTokenError) as ctx:
                    refresh_access_token("https://oauth.example.test/token", "id", "refresh")
                self.assertEqual(str(ctx.exception), f"OAuth token endpoint returned HTTP {status}")
                self.assertTrue(body.closed)

    def test_redirect_handler_refuses_all_redirect_statuses(self):
        handler = _RejectRedirects()
        request = Request("https://oauth.example.test/token", data=b"refresh_token=secret")
        for status in (301, 302, 303, 307, 308):
            for target in ("https://other.example.test/token", "http://oauth.example.test/token"):
                with self.subTest(status=status, target=target):
                    self.assertIsNone(handler.redirect_request(request, None, status, "", {}, target))

    @patch("maillab.oauth.build_opener")
    def test_transport_installs_redirect_rejection(self, build_opener):
        request = Request("https://oauth.example.test/token", data=b"refresh_token=secret")
        urlopen(request, timeout=3)
        self.assertIsInstance(build_opener.call_args.args[0], _RejectRedirects)
        build_opener.return_value.open.assert_called_once_with(request, timeout=3)

    def test_rejects_non_https_endpoint(self):
        with self.assertRaisesRegex(OAuthTokenError, "HTTPS"):
            refresh_access_token("http://oauth.example.test/token", "id", "refresh")

    @patch("maillab.oauth.urlopen")
    def test_missing_access_token_is_safe_error(self, urlopen):
        urlopen.return_value = _Response({"error": "invalid_grant"})
        with self.assertRaisesRegex(OAuthTokenError, "invalid_grant"):
            refresh_access_token("https://oauth.example.test/token", "id", "refresh")


    @patch("maillab.oauth.urlopen")
    def test_unknown_provider_error_is_not_disclosed(self, urlopen):
        urlopen.return_value = _Response({"error": "SensitiveToken123"})
        with self.assertRaisesRegex(OAuthTokenError, "invalid_response") as ctx:
            refresh_access_token("https://oauth.example.test/token", "id", "refresh")
        self.assertNotIn("SensitiveToken123", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
