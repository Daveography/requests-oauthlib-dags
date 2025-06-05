# Device Authorization Grant Session (DAGS) for Requests-OAuthlib

> "Good dags. D'ya like dags?" - Mickey O'Neil, Snatch (2000) 

Provides OAuth2 Sessions that support Device Authorization Grant flows as defined in [RFC 8628](https://datatracker.ietf.org/doc/html/rfc8628).

The `DeviceAuthorizationGrantSession` class extends [`requests_oauthlib.OAuth2Session`](https://requests-oauthlib.readthedocs.io/en/latest/oauth2_workflow.html) and leverages [`oauthlib.oauth2.rfc8628.clients.DeviceClient`](https://oauthlib.readthedocs.io/en/latest/oauth2/clients/deviceclient.html) to initiate a Device Authorization Grant flow.

Calling the session's `authorize()` method will prompt the user to authorize the device and block the thread until a response is received from the authorizing server, or until the server-issued device code expires.

Right now, the library prints a message to `stdout` with the authorization URL. Future enhancements may include automatic browser launch, and perhaps additional options that don't require blocking the thread.

**NOTE:** This project is not affiliated with [Requests-OAuthlib](https://github.com/requests/requests-oauthlib) or any of its dependent libraries.


## Install
```bash
pip install requests-oauthlib-dags
```


## Examples

```python
from requests_oauthlib_dags import DeviceAuthorizationGrantSession

client_id = "your_client_id"
device_endpoint = "https://your_auth_server_device_grant_endpoint"
token_endpoint = "https://your_auth_server_token_endpoint"

session = DeviceAuthorizationGrantSession(client_id)
token = session.authorize(
    device_auth_url=device_authorization_endpoint,
    token_url=token_endpoint,
)
# Prompt with auth url is output to `stdout`; execution resumes when the auth server accepts the user device grant.
print(token)

# Attempt to access a protected resource:
response = session.get("https://somesite.com/secure/resource")
```

### Automatic Token Refresh

To avoid requiring clients to re-authorize whenever the access token expires, the `DeviceAuthorizationGrantSession` supports refreshing tokens via the same mechanism as OAuth2Session; see [Refreshing tokens](https://requests-oauthlib.readthedocs.io/en/latest/oauth2_workflow.html#refreshing-tokens) for more details.

The following example uses [`keyring`](https://pypi.org/project/keyring/) to securely store the offline refresh token and use it to obtain a current access token:

```python
import keyring
from requests_oauthlib_dags import DeviceAuthorizationGrantSession

client_id = "your_client_id"
device_endpoint = "https://your_auth_server_device_grant_endpoint"
token_endpoint = "https://your_auth_server_token_endpoint"
keyring_service = "my_service"
keyring_username = "my_username"

def update_token(token):
    keyring.set_password(keyring_service, keyring_username, token["refresh_token"])

session = DeviceAuthorizationGrantSession(
    client_id,
    auto_refresh_url=token_endpoint,  # Enable auto refresh
    token_updater=update_token,
)

refresh_token = keyring.get_password(keyring_service, keyring_username)  # Try to get a stored refresh token

if refresh_token is not None:
    # Use the refresh token
    token = session.refresh_token(token_url=token_endpoint, refresh_token=refresh_token)
else:
    # No existing refresh token, start the grant flow
    token = session.authorize(
        device_auth_url=device_authorization_endpoint,
        token_url=token_endpoint,
    )
    update_token(token)
    # Prompt with auth url is output to `stdout`; execution resumes when the auth server accepts the user device grant.

print(token)

# Attempt to access a protected resource:
response = session.get("https://somesite.com/secure/resource")
```

### Default Headers

You can also configure the Session to always provide a set of default headers that will be provided with all requests:

```python
session = DeviceAuthorizationGrantSession(
    client_id,
    headers={"Content-Type": "application/json"},
)
```


## Contributing

This package utilizes [Poetry](https://python-poetry.org) for dependency management and [pre-commit](https://pre-commit.com/) for ensuring code formatting is automatically done and code style checks are performed.

```bash
git clone https://github.com/Daveography/requests-oauthlib-dags.git requests-oauthlib-dags
cd requests-oauthlib-dags
pip install poetry
poetry install
poetry run pre-commit install
poetry run pre-commit autoupdate
```
