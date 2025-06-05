import time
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
    "verification_uri_complete": "https://example.com/verify?user_code=test_user_code",
    "expires_in": 3600
}
    """,
)

mock_device_auth_short_expiry_response = mock.MagicMock(
    status_code=200,
    text="""
{
    "device_code": "test_device_code",
    "user_code": "test_user_code",
    "verification_uri": "https://example.com/verify",
    "verification_uri_complete": "https://example.com/verify?user_code=test_user_code",
    "expires_in": 5
}
    """,
)

mock_device_access_token_auth_pending_response = mock.MagicMock(
    status_code=400,
    text='{"error": "authorization_pending"}',
)

mock_device_access_token_slow_down_response = mock.MagicMock(
    status_code=400,
    text='{"error": "slow_down"}',
)

mock_device_access_token_expired_response = mock.MagicMock(
    status_code=400,
    text='{"error": "expired_token"}',
)

mock_device_access_token_access_denied_response = mock.MagicMock(
    status_code=400,
    text='{"error": "access_denied"}',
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
                mock_device_access_token_auth_pending_response,
                mock_device_access_token_granted_response,
            ]
        )

        start = time.time()
        resp = session.authorize("https://example.com/authorize", "https://example.com/token")
        end = time.time()

        # Ensure response is the access token
        self.assertDictEqual(resp, {"access_token": "test_token"})

        # Ensure the time taken was at least as long as the default interval
        self.assertGreaterEqual(end - start, session.DEFAULT_DEVICE_CODE_INTERVAL_SECONDS)

        # Ensure client id in initial request body
        self.assertIn("client_id=test_client_id", session.send.mock_calls[0][1][0].body)

        # Ensure grant type in device auth request body
        self.assertIn(
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code",
            session.send.mock_calls[1][1][0].body,
        )

        # Ensure device code in device auth request body
        self.assertIn("device_code=test_device_code", session.send.mock_calls[1][1][0].body)

        # Ensure offline_access scope in device auth request body
        self.assertIn("scope=offline_access", session.send.mock_calls[1][1][0].body)

    def test_should_raise_on_token_expired_response(self):
        session = DeviceAuthorizationGrantSession(client_id="test_client_id")

        session.send = mock.MagicMock(
            side_effect=[
                mock_device_auth_response,
                mock_device_access_token_auth_pending_response,
                mock_device_access_token_expired_response,
            ]
        )

        with self.assertRaises(exception.ExpiredDeviceCodeError):
            session.authorize("https://example.com/authorize", "https://example.com/token")

    def test_should_raise_timeout_after_token_expired(self):
        session = DeviceAuthorizationGrantSession(client_id="test_client_id")

        session.send = mock.MagicMock(
            side_effect=[
                mock_device_auth_short_expiry_response,
                mock_device_access_token_auth_pending_response,
                mock_device_access_token_auth_pending_response,
            ]
        )

        with self.assertRaises(exception.DeviceAuthorizationTimeoutError):
            session.authorize("https://example.com/authorize", "https://example.com/token")

    def test_should_raise_on_access_denied_response(self):
        session = DeviceAuthorizationGrantSession(client_id="test_client_id")

        session.send = mock.MagicMock(
            side_effect=[
                mock_device_auth_short_expiry_response,
                mock_device_access_token_auth_pending_response,
                mock_device_access_token_access_denied_response,
            ]
        )

        with self.assertRaises(AccessDeniedError):
            session.authorize("https://example.com/authorize", "https://example.com/token")

    def test_should_authorize_device_after_slow_down_response(self):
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
        resp = session.authorize("https://example.com/authorize", "https://example.com/token")
        end = time.time()

        # Ensure response is the access token
        self.assertDictEqual(resp, {"access_token": "test_token"})

        # Ensure the time taken was at least as long as i+i^2
        interval = session.DEFAULT_DEVICE_CODE_INTERVAL_SECONDS

        expected_time = interval + (interval ^ 2)
        self.assertGreaterEqual(end - start, expected_time)
