"""Sign-in for the web admin console (ADR 0002, B1) with AUTH_MODE=oidc.

The console is reached by IP address on most installs, and IdPs such as Google refuse redirect URIs on bare
IP addresses, so the browser uses the same device sign-in (RFC 8628) as the tether CLI: the Policy API starts
the flow with the IdP, the person enters the code at the IdP, and the Policy API exchanges the device code for
an ID token, checks it exactly as every other call does (verify_user_token) and hands it to the browser.
The browser keeps it in memory and sends it as a bearer token: there is no cookie, so no CSRF.

With AUTH_MODE=mtls the console uses POST /v1/auth/token (the browser presents the person's certificate).
"""
import json
import urllib.error
import urllib.parse
import urllib.request

from fastapi import HTTPException

from . import auth
from .auth import env

GRANT = "urn:ietf:params:oauth:grant-type:device_code"
# Overridable in tests.
opener = urllib.request.build_opener()


def _client() -> dict:
    client = {"client_id": env("OIDC_AUDIENCE")}
    if not client["client_id"] or not env("OIDC_ISSUER"):
        raise HTTPException(500, "OIDC is not configured")
    if env("OIDC_CLIENT_SECRET"):
        client["client_secret"] = env("OIDC_CLIENT_SECRET")  # Google's "TVs and Limited Input" clients need it
    return client


def _post(url: str, form: dict) -> tuple[int, dict]:
    req = urllib.request.Request(url, data=urllib.parse.urlencode(form).encode(), method="POST",
                                 headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"})
    try:
        with opener.open(req, timeout=10) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.load(e)
        except ValueError:
            return e.code, {}
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise HTTPException(502, f"the sign-in service cannot be reached: {e}")


def _endpoints() -> dict:
    try:
        d = auth._discovery(env("OIDC_ISSUER"))
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise HTTPException(502, f"the sign-in service cannot be reached: {e}")
    if "device_authorization_endpoint" not in d:
        raise HTTPException(501, "the sign-in service does not offer device sign-in (RFC 8628)")
    return d


def start() -> dict:
    d = _endpoints()
    status, a = _post(d["device_authorization_endpoint"], {"client_id": _client()["client_id"], "scope": env("OIDC_SCOPE", "openid email profile")})
    uri = a.get("verification_uri") or a.get("verification_url")  # Google says verification_url
    if status != 200 or not (a.get("device_code") and a.get("user_code") and uri):
        raise HTTPException(502, f"the sign-in service refused device sign-in: {a.get('error', status)}")
    return {"device_code": a["device_code"], "user_code": a["user_code"], "verification_uri": uri,
            "verification_uri_complete": a.get("verification_uri_complete"),
            "interval": int(a.get("interval") or 5), "expires_in": int(a.get("expires_in") or 600)}


def exchange(device_code: str) -> dict:
    """The IdP's token response for a finished sign-in. 428 while the person has not finished yet."""
    d = _endpoints()
    status, t = _post(d["token_endpoint"], {"grant_type": GRANT, "device_code": device_code, **_client()})
    if status == 200:
        if "id_token" not in t:
            raise HTTPException(502, "the sign-in service returned no ID token (is openid in OIDC_SCOPE?)")
        return t
    err = t.get("error")
    if err in ("authorization_pending", "slow_down"):
        raise HTTPException(428, err)
    raise HTTPException(401, f"sign-in failed: {err or status}")
