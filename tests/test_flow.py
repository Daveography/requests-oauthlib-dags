import time
from io import StringIO
from unittest import TestCase, mock

from oauthlib.oauth2.rfc6749.errors import AccessDeniedError

from requests_oauthlib_dags import DeviceAuthorizationGrantSession, exception

mock_device_auth_response = mock.MagicMock(
    status_code=200,
    text="""
{
    "device_code": "test_device_code",
    "user_code": "test_user_code",
    "verification_uri": "https://example.com/verify",
    "expires_in": 3600
}
    """,
)

mock_device_access_token_auth_pending_response = mock.MagicMock(
    status_code=400,
    text='{"error": "authorization_pending"}',
)

mock_device_access_token_granted_response = mock.MagicMock(
    status_code=200,
    text='{"access_token": "test_token"}',
)


class DeviceAuthorizationGrantSessionFlowTest(TestCase):
    def test_should_authorize_device(self):
        session = DeviceAuthorizationGrantSession(client_id="test_client_id")

        session.send = mock.MagicMock(
            side_effect=[
                mock_device_auth_response,
                mock_device_access_token_granted_response,
            ]
        )

        resp = session.start_flow("https://example.com/authorize", "https://example.com/token")

        # Ensure response is the access token
        self.assertDictEqual(resp, {"access_token": "test_token"})

        # Ensure client id in initial request body
        self.assertIn("client_id=test_client_id", session.send.mock_calls[0][1][0].body)

        # Ensure grant type in device auth request body
        self.assertIn(
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code",
            session.send.mock_calls[1][1][0].body,
        )

        # Ensure device code in device auth request body
        self.assertIn("device_code=test_device_code", session.send.mock_calls[1][1][0].body)

    def test_should_authorize_device_with_pending_response(self):
        session = DeviceAuthorizationGrantSession(client_id="test_client_id")

        session.send = mock.MagicMock(
            side_effect=[
                mock_device_auth_response,
                mock_device_access_token_auth_pending_response,
                mock_device_access_token_granted_response,
            ]
        )

        start = time.time()
        resp = session.start_flow("https://example.com/authorize", "https://example.com/token")
        end = time.time()

        # Ensure response is the access token
        self.assertDictEqual(resp, {"access_token": "test_token"})

        # Ensure the time taken was at least as long as the default interval
        self.assertGreaterEqual(end - start, session.DEFAULT_DEVICE_CODE_INTERVAL_SECONDS)

    def test_should_output_url_and_user_code_to_stdout(self):
        session = DeviceAuthorizationGrantSession(client_id="test_client_id")

        session.send = mock.MagicMock(
            side_effect=[
                mock_device_auth_response,
                mock_device_access_token_granted_response,
            ]
        )

        with mock.patch("sys.stdout", new=StringIO()) as mock_out:
            session.start_flow("https://example.com/authorize", "https://example.com/token")
            out = mock_out.getvalue()

        self.assertIn("https://example.com/verify", out)
        self.assertIn("test_user_code", out)

    def test_should_output_complete_url_to_stdout_when_provided(self):
        mock_device_auth_response_with_complete_uri = mock.MagicMock(
            status_code=200,
            text="""
        {
            "device_code": "test_device_code",
            "user_code": "test_user_code",
            "verification_uri": "https://example.com/verify",
            "verification_uri_complete": "https://example.com/verify?user_code=test_uri_user_code",
            "expires_in": 3600
        }
            """,
        )

        session = DeviceAuthorizationGrantSession(client_id="test_client_id")

        session.send = mock.MagicMock(
            side_effect=[
                mock_device_auth_response_with_complete_uri,
                mock_device_access_token_granted_response,
            ]
        )

        with mock.patch("sys.stdout", new=StringIO()) as mock_out:
            session.start_flow("https://example.com/authorize", "https://example.com/token")
            out = mock_out.getvalue()

        self.assertIn("https://example.com/verify?user_code=test_uri_user_code", out)
        self.assertIn("test_user_code", out)

    def test_should_raise_on_token_expired_response(self):
        mock_device_access_token_expired_response = mock.MagicMock(
            status_code=400,
            text='{"error": "expired_token"}',
        )

        session = DeviceAuthorizationGrantSession(client_id="test_client_id")

        session.send = mock.MagicMock(
            side_effect=[
                mock_device_auth_response,
                mock_device_access_token_expired_response,
            ]
        )

        with self.assertRaises(exception.ExpiredDeviceCodeError):
            session.start_flow("https://example.com/authorize", "https://example.com/token")

    def test_should_raise_timeout_after_token_expired(self):
        mock_device_auth_short_expiry_response = mock.MagicMock(
            status_code=200,
            text="""
        {
            "device_code": "test_device_code",
            "user_code": "test_user_code",
            "verification_uri": "https://example.com/verify",
            "expires_in": 5
        }
            """,
        )

        session = DeviceAuthorizationGrantSession(client_id="test_client_id")

        session.send = mock.MagicMock(
            side_effect=[
                mock_device_auth_short_expiry_response,
                mock_device_access_token_auth_pending_response,
                mock_device_access_token_auth_pending_response,
            ]
        )

        with self.assertRaises(exception.DeviceAuthorizationTimeoutError):
            session.start_flow("https://example.com/authorize", "https://example.com/token")

    def test_should_raise_on_access_denied_response(self):
        mock_device_access_token_access_denied_response = mock.MagicMock(
            status_code=400,
            text='{"error": "access_denied"}',
        )

        session = DeviceAuthorizationGrantSession(client_id="test_client_id")

        session.send = mock.MagicMock(
            side_effect=[
                mock_device_auth_response,
                mock_device_access_token_access_denied_response,
            ]
        )

        with self.assertRaises(AccessDeniedError):
            session.start_flow("https://example.com/authorize", "https://example.com/token")

    def test_should_authorize_device_after_slow_down_response(self):
        mock_device_access_token_slow_down_response = mock.MagicMock(
            status_code=400,
            text='{"error": "slow_down"}',
        )

        session = DeviceAuthorizationGrantSession(client_id="test_client_id")

        session.send = mock.MagicMock(
            side_effect=[
                mock_device_auth_response,
                mock_device_access_token_auth_pending_response,
                mock_device_access_token_slow_down_response,
                mock_device_access_token_granted_response,
            ]
        )

        start = time.time()
        resp = session.start_flow("https://example.com/authorize", "https://example.com/token")
        end = time.time()

        # Ensure response is the access token
        self.assertDictEqual(resp, {"access_token": "test_token"})

        # Ensure the time taken was at least as long as i+i^2
        interval = session.DEFAULT_DEVICE_CODE_INTERVAL_SECONDS

        expected_time = interval + (interval ^ 2)
        self.assertGreaterEqual(end - start, expected_time)

    def test_should_attempt_to_start_browser_when_try_open_browser_true(self):
        session = DeviceAuthorizationGrantSession(client_id="test_client_id")

        session.send = mock.MagicMock(
            side_effect=[
                mock_device_auth_response,
                mock_device_access_token_granted_response,
            ]
        )

        with mock.patch("requests_oauthlib_dags.session.webbrowser.open") as mock_browser_open:
            session.start_flow("https://example.com/authorize", "https://example.com/token", try_open_browser=True)
            mock_browser_open.assert_called_once_with("https://example.com/verify", new=2, autoraise=True)
