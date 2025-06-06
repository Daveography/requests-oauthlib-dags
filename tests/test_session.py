from io import StringIO
from unittest import TestCase, mock

from oauthlib.oauth2 import BackendApplicationClient, DeviceClient
from oauthlib.oauth2.rfc6749.errors import InsecureTransportError, InvalidScopeError

from requests_oauthlib_dags import DeviceAuthorizationGrantSession, exception


class DeviceAuthorizationGrantSessionTest(TestCase):
    def test_should_raise_if_provided_client_is_not_device_client(self):
        client = BackendApplicationClient(client_id="test_client_id")
        with self.assertRaises(ValueError):
            DeviceAuthorizationGrantSession(client_id="test_client_id", client=client)  # type: ignore

    def test_should_create_device_client_if_not_provided(self):
        session = DeviceAuthorizationGrantSession(client_id="test_client_id")
        self.assertIsInstance(session._client, DeviceClient)

    def test_should_set_client_id_and_scope_on_created_device_client(self):
        session = DeviceAuthorizationGrantSession(client_id="test_client_id", scope=["openid", "email", "profile"])
        self.assertEqual("test_client_id", session._client.client_id)
        self.assertListEqual(["openid", "email", "profile"], session._client.scope)  # type: ignore

    def test_should_include_provided_default_headers(self):
        headers = {"User-Agent": "test_dags_session"}

        def verifier(r, **kwargs):
            default_header = r.headers.get(str("User-Agent"), None)
            self.assertEqual(default_header, "test_dags_session")
            resp = mock.MagicMock()
            return resp

        session = DeviceAuthorizationGrantSession(client_id="test_client_id", headers=headers)
        session.send = verifier  # type: ignore
        session.get("https://i.b")

    def test_authorization_url_should_raise_if_url_is_not_secure(self):
        session = DeviceAuthorizationGrantSession(client_id="test_client_id")
        with self.assertRaises(InsecureTransportError):
            session.authorization_url("http://example.com/authorize")

    def test_should_include_client_id_in_auth_request_params(self):
        session = DeviceAuthorizationGrantSession(client_id="test_client_id")
        params = session.prepare_device_authorization_request_params()
        self.assertEqual("test_client_id", params["client_id"])

    def test_should_format_scope_in_auth_request_params(self):
        session = DeviceAuthorizationGrantSession(client_id="test_client_id", scope=["openid", "email", "profile"])
        params = session.prepare_device_authorization_request_params()
        self.assertEqual("openid email profile", params["scope"])

    def test_should_format_provided_scope_in_auth_request_params(self):
        session = DeviceAuthorizationGrantSession(client_id="test_client_id")
        params = session.prepare_device_authorization_request_params(scope=["openid", "email", "profile"])
        self.assertEqual("openid email profile", params["scope"])

    def test_should_parse_url_and_user_code_from_auth_request_response(self):
        response_body = """
{
    "device_code": "test_device_code",
    "user_code": "test_user_code",
    "verification_uri": "https://example.com/verify",
    "expires_in": 3600
}
"""
        session = DeviceAuthorizationGrantSession(client_id="test_client_id")
        url, state = session.parse_device_authorization_request_body_response(response_body)
        self.assertEqual("https://example.com/verify", url)
        self.assertEqual("test_user_code", state)

    def test_should_parse_complete_url_and_user_code_from_auth_request_response(self):
        response_body = """
{
    "device_code": "test_device_code",
    "user_code": "test_user_code",
    "verification_uri": "https://example.com/verify",
    "verification_uri_complete": "https://example.com/verify?user_code=test_user_code",
    "expires_in": 3600
}
"""
        session = DeviceAuthorizationGrantSession(client_id="test_client_id")
        url, state = session.parse_device_authorization_request_body_response(response_body)
        self.assertEqual("https://example.com/verify?user_code=test_user_code", url)
        self.assertEqual("test_user_code", state)

    def test_should_set_device_code_from_auth_request_response(self):
        response_body = """
{
    "device_code": "test_device_code",
    "user_code": "test_user_code",
    "verification_uri": "https://example.com/verify",
    "expires_in": 3600
}
"""
        session = DeviceAuthorizationGrantSession(client_id="test_client_id")
        session.parse_device_authorization_request_body_response(response_body)
        self.assertEqual("test_device_code", session.device_code)

    def test_should_set_device_code_expiry_from_auth_request_response(self):
        response_body = """
{
    "device_code": "test_device_code",
    "user_code": "test_user_code",
    "verification_uri": "https://example.com/verify",
    "expires_in": 3600
}
"""
        session = DeviceAuthorizationGrantSession(client_id="test_client_id")
        session.parse_device_authorization_request_body_response(response_body)
        self.assertEqual(3600, session.device_code_expires_in)

    def test_should_set_device_code_interval_from_auth_request_response(self):
        response_body = """
{
    "device_code": "test_device_code",
    "user_code": "test_user_code",
    "verification_uri": "https://example.com/verify",
    "expires_in": 3600,
    "interval": 15
}
"""
        session = DeviceAuthorizationGrantSession(client_id="test_client_id")
        session.parse_device_authorization_request_body_response(response_body)
        self.assertEqual(15, session.device_code_interval)

    def test_should_use_default_device_code_interval_when_not_provided_in_auth_request_response(self):
        response_body = """
{
    "device_code": "test_device_code",
    "user_code": "test_user_code",
    "verification_uri": "https://example.com/verify",
    "expires_in": 3600
}
"""
        session = DeviceAuthorizationGrantSession(client_id="test_client_id")
        session.parse_device_authorization_request_body_response(response_body)
        self.assertEqual(session.DEFAULT_DEVICE_CODE_INTERVAL_SECONDS, session.device_code_interval)

    def test_should_raise_if_device_auth_params_missing_device_code(self):
        session = DeviceAuthorizationGrantSession(client_id="test_client_id")

        params = {
            "user_code": "test_user_code",
            "verification_uri": "https://example.com/verify",
            "expires_in": 3600,
        }

        with self.assertRaises(exception.MissingDeviceCodeError):
            session.validate_device_authorization_parameters(params=params)

    def test_should_raise_if_device_auth_params_missing_user_code(self):
        session = DeviceAuthorizationGrantSession(client_id="test_client_id")

        params = {
            "device_code": "test_device_code",
            "verification_uri": "https://example.com/verify",
            "expires_in": 3600,
        }

        with self.assertRaises(exception.MissingUserCodeError):
            session.validate_device_authorization_parameters(params=params)

    def test_should_raise_if_device_auth_params_missing_verification_uri(self):
        session = DeviceAuthorizationGrantSession(client_id="test_client_id")

        params = {
            "device_code": "test_device_code",
            "user_code": "test_user_code",
            "expires_in": 3600,
        }

        with self.assertRaises(exception.MissingVerificationUriError):
            session.validate_device_authorization_parameters(params=params)

    def test_should_raise_if_device_auth_params_missing_expires_in(self):
        session = DeviceAuthorizationGrantSession(client_id="test_client_id")

        params = {
            "device_code": "test_device_code",
            "user_code": "test_user_code",
            "verification_uri": "https://example.com/verify",
        }

        with self.assertRaises(exception.MissingExpiresInError):
            session.validate_device_authorization_parameters(params=params)  # type: ignore

    def test_should_raise_auth_pending_error_if_in_access_token_response(self):
        session = DeviceAuthorizationGrantSession(client_id="test_client_id")

        response = mock.MagicMock(text='{"error": "authorization_pending"}')

        with self.assertRaises(exception.AuthorizationPendingError):
            session.validate_device_access_token_response(response=response)

    def test_should_raise_slow_down_error_if_in_access_token_response(self):
        session = DeviceAuthorizationGrantSession(client_id="test_client_id")

        response = mock.MagicMock(text='{"error": "slow_down"}')

        with self.assertRaises(exception.SlowDownError):
            session.validate_device_access_token_response(response=response)

    def test_should_raise_expired_device_code_error_if_in_access_token_response(self):
        session = DeviceAuthorizationGrantSession(client_id="test_client_id")

        response = mock.MagicMock(text='{"error": "expired_token"}')

        with self.assertRaises(exception.ExpiredDeviceCodeError):
            session.validate_device_access_token_response(response=response)

    def test_should_raise_other_oauth2_error_if_in_access_token_response(self):
        session = DeviceAuthorizationGrantSession(client_id="test_client_id")

        response = mock.MagicMock(text='{"error": "invalid_scope"}')

        with self.assertRaises(InvalidScopeError):
            session.validate_device_access_token_response(response=response)

    def test_should_raise_if_authorization_url_is_not_secure(self):
        session = DeviceAuthorizationGrantSession(client_id="test_client_id")
        with self.assertRaises(InsecureTransportError):
            session.authorize("http://example.com/authorize", user_code="test_user_code")

    def test_should_output_url_and_user_code_to_stdout(self):
        session = DeviceAuthorizationGrantSession(client_id="test_client_id")

        with mock.patch("sys.stdout", new=StringIO()) as mock_out:
            session.authorize("https://example.com/verify", "test_user_code")
            out = mock_out.getvalue()

        self.assertIn("https://example.com/verify", out)
        self.assertIn("test_user_code", out)

    def test_should_attempt_to_start_browser_when_try_open_browser_true(self):
        session = DeviceAuthorizationGrantSession(client_id="test_client_id")

        with mock.patch("requests_oauthlib_dags.session.webbrowser.open") as mock_browser_open:
            session.authorize("https://example.com/verify", "test_user_code", try_open_browser=True)
            mock_browser_open.assert_called_once_with("https://example.com/verify", new=2, autoraise=True)

    def test_should_output_url_and_user_code_to_stdout_even_if_try_open_browser_true(self):
        session = DeviceAuthorizationGrantSession(client_id="test_client_id")

        with mock.patch("requests_oauthlib_dags.session.webbrowser.open"):
            with mock.patch("sys.stdout", new=StringIO()) as mock_out:
                session.authorize("https://example.com/verify", "test_user_code", try_open_browser=True)
                out = mock_out.getvalue()

        self.assertIn("https://example.com/verify", out)
        self.assertIn("test_user_code", out)

    def test_check_authorization_should_return_true_if_access_token_obtained(self):
        session = DeviceAuthorizationGrantSession(client_id="test_client_id")

        with mock.patch("requests_oauthlib_dags.session.DeviceAuthorizationGrantSession.fetch_token") as mock_fetch:
            mock_fetch.return_value = {"access_token": "test_access_token"}
            result = session.check_authorization("https://example.com/token")

        self.assertTrue(result)

    def test_check_authorization_should_return_false_if_access_token_not_obtained(self):
        session = DeviceAuthorizationGrantSession(client_id="test_client_id")

        with mock.patch("requests_oauthlib_dags.session.DeviceAuthorizationGrantSession.fetch_token") as mock_fetch:
            mock_fetch.side_effect = exception.AuthorizationPendingError()
            result = session.check_authorization("https://example.com/token")

        self.assertFalse(result)

    def test_check_authorization_should_raise_if_response_is_slow_down(self):
        session = DeviceAuthorizationGrantSession(client_id="test_client_id")

        with mock.patch("requests_oauthlib_dags.session.DeviceAuthorizationGrantSession.fetch_token") as mock_fetch:
            mock_fetch.side_effect = exception.SlowDownError()

            with self.assertRaises(exception.SlowDownError):
                session.check_authorization("https://example.com/token")

    def test_check_authorization_should_raise_if_other_error_response(self):
        session = DeviceAuthorizationGrantSession(client_id="test_client_id")

        with mock.patch("requests_oauthlib_dags.session.DeviceAuthorizationGrantSession.fetch_token") as mock_fetch:
            mock_fetch.side_effect = exception.ExpiredDeviceCodeError()

            with self.assertRaises(exception.ExpiredDeviceCodeError):
                session.check_authorization("https://example.com/token")
