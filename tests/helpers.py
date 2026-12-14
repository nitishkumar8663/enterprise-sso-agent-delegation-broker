"""Shared test helper: build an in-memory broker."""

import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from broker.server import Broker

BASE_URL = "http://127.0.0.1:18796"


def make_broker():
    return Broker(base_url=BASE_URL)


def mint_for(broker, username, scopes):
    """Mint a token for a fixture user with the given scopes."""
    user = broker.users.get_by_username(username)
    token, _claims = broker.jwt.mint(user, scopes)
    return token


def mint_via_oidc(broker, username, password, scopes):
    """Run the real OIDC flow for a user and return the token dict."""
    import base64
    import json
    import urllib.parse
    user = broker.users.authenticate(username, password)
    assert user is not None, "fixture login failed for %s" % username
    scope_param = urllib.parse.quote(" ".join(scopes))
    uri = ("%s/authorize?response_type=code&client_id=broker-demo-client"
           "&redirect_uri=%s&scope=%s&state=test-state"
           % (BASE_URL, urllib.parse.quote(BASE_URL + "/callback"),
              scope_param))
    headers, _body, status = broker.oidc.authorize(uri, user["id"])
    assert status == 302, "authorize status %s" % status
    location = headers.get("Location", "")
    query = urllib.parse.parse_qs(urllib.parse.urlparse(location).query)
    code = query["code"][0]
    assert query["state"][0] == "test-state"
    body = urllib.parse.urlencode({
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": BASE_URL + "/callback",
        "client_id": "broker-demo-client",
        "client_secret": "demo-secret",
    })
    _h, token_body, status = broker.oidc.token(
        BASE_URL + "/token", "POST", body,
        {"Content-Type": "application/x-www-form-urlencoded"})
    assert status == 200, "token status %s body %s" % (status, token_body)
    return json.loads(token_body)
