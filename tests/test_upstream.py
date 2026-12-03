"""Outbound calls to msu.io (login.post_r / login.get_r).

Cloudflare in front of msu.io sometimes answers a datacenter IP with a
challenge page (403, `cf-mitigated: challenge`). That call never reached
msu.io, so it is retried; nothing else is. Network access stays blocked by
conftest's tripwire: each test swaps requests.post/get for canned replies.
"""
import json
import logging

import pytest
import requests
from requests.structures import CaseInsensitiveDict

import login

URL = "https://msu.io/maplestoryn/api/web/message"
ADDRESS = "0x" + "ab" * 20


def reply(status=200, payload=None, html=None, challenge=False):
    r = requests.Response()
    r.status_code = status
    r.encoding = "utf-8"
    headers = {"Content-Type": "text/html" if html is not None else "application/json"}
    if challenge:
        headers.update({"Cf-Mitigated": "challenge", "Server": "cloudflare"})
    r.headers = CaseInsensitiveDict(headers)
    r._content = (html if html is not None else json.dumps(payload or {})).encode()
    return r


CHALLENGE = reply(403, html="<!doctype html><title>MapleStory Universe</title>", challenge=True)


@pytest.fixture
def wire(monkeypatch):
    """Replaces requests.post/get with a queue of replies (or exceptions) and
    login._sleep with a recorder."""
    class Wire:
        def __init__(self):
            self.queue, self.sent, self.slept = [], [], []

        def send(self, url, **kwargs):
            self.sent.append((url, kwargs))
            item = self.queue.pop(0)
            if isinstance(item, Exception):
                raise item
            return item

    w = Wire()
    monkeypatch.setattr(login.requests, "post", w.send)
    monkeypatch.setattr(login.requests, "get", w.send)
    monkeypatch.setattr(login, "_sleep", w.slept.append)
    return w


def test_challenge_then_success_is_retried_and_returns_the_reply(wire):
    wire.queue = [CHALLENGE, reply(payload={"message": "hi"})]
    result, cookies, status = login.post_r(URL, {"address": ADDRESS})
    assert (result, status) == ({"message": "hi"}, 200)
    assert cookies == {}
    assert len(wire.sent) == 2
    assert wire.sent[1][1]["json"] == {"address": ADDRESS}  # same body resent
    assert wire.slept == [login.CHALLENGE_RETRY_DELAYS[0]]


def test_challenge_on_every_attempt_gives_up_after_the_retry_budget(wire, caplog):
    caplog.set_level(logging.INFO)
    wire.queue = [CHALLENGE] * (len(login.CHALLENGE_RETRY_DELAYS) + 1)
    assert login.post_r(URL, {}) == (None, None, None)
    assert len(wire.sent) == len(login.CHALLENGE_RETRY_DELAYS) + 1
    assert wire.slept == list(login.CHALLENGE_RETRY_DELAYS)
    assert sum(login.CHALLENGE_RETRY_DELAYS) <= 2  # holds a waitress thread
    assert "giving up" in caplog.text


def test_get_is_retried_on_challenge_too(wire):
    wire.queue = [CHALLENGE, reply(payload={"account": {}})]
    assert login.get_r(f"https://msu.io/maplestoryn/api/web/account/{ADDRESS}")[0] == {"account": {}}
    assert len(wire.sent) == 2


@pytest.mark.parametrize("item", [
    reply(404, html="<!DOCTYPE html><html>not found</html>"),     # plain non-JSON
    reply(403, html="<html>forbidden</html>"),                    # 403 without the challenge header
    reply(429, html="rate limited"),
    requests.Timeout("read timed out"),                           # may have been processed
    requests.ConnectionError("reset"),
])
def test_other_failures_are_not_retried(wire, item):
    wire.queue = [item]
    assert login.post_r(URL, {}) == (None, None, None)
    assert len(wire.sent) == 1
    assert wire.slept == []


def test_json_error_reply_is_returned_as_is_without_retry(wire):
    wire.queue = [reply(502, payload={"code": 14, "message": "unavailable"})]
    assert login.post_r(URL, {}) == ({"code": 14, "message": "unavailable"}, {}, 502)
    assert len(wire.sent) == 1


def test_failure_log_names_the_endpoint_and_status_but_not_the_address(wire, caplog):
    caplog.set_level(logging.DEBUG)
    wire.queue = [reply(404, html="<html>nope</html>")]
    assert login.get_r(f"https://msu.io/maplestoryn/api/web/account/{ADDRESS}?jwt=secret") == (None, None, None)
    assert "/maplestoryn/api/web/account/{address}" in caplog.text
    assert "HTTP 404" in caplog.text
    assert ADDRESS not in caplog.text and "secret" not in caplog.text


def test_step3_survives_a_challenged_game_message(wire, monkeypatch, browser, wallet):
    """End to end through the real post_r: step 3 used to answer
    'Failed to get game message' whenever Cloudflare challenged the call."""
    monkeypatch.setattr(login, "refresh_web_token", lambda c, auth_jwt=None: dict(c))
    login.user_sessions["sid"] = {
        "client": "198.51.100.10", "pending": False, "signed_in": True,
        "address": wallet.address, "cookies": {}, "auth_jwt": None,
        "jwt_candidates": [], "created_at": login.time.time(),
        "born_at": login.time.time(), "login_address": wallet.address,
        "step1_message": "m1", "step3_message": None,
    }
    browser.client.set_cookie(login.SESSION_COOKIE_NAME, "sid")
    wire.queue = [CHALLENGE, reply(payload={"message": "launch nonce 1"})]
    r = browser.step3()
    assert r.status_code == 200
    assert r.get_json() == {"success": True, "message": "launch nonce 1"}
    assert login.user_sessions["sid"]["step3_message"] == "launch nonce 1"


def test_upstream_error_codes_keeps_enums_and_drops_free_text():
    reply_body = {
        "code": 3,
        "message": "token 0xdeadbeef mismatched",
        "details": [{"code": "ACCOUNT_ERROR_CODE_MISMATCHED_STORED_TOKEN"},
                    {"code": "not an enum; DROP TABLE"}],
    }
    assert login.upstream_error_codes(reply_body) == \
        "ACCOUNT_ERROR_CODE_MISMATCHED_STORED_TOKEN | code 3"
    assert login.upstream_error_codes(None) == "no-json"
    assert login.upstream_error_codes({}) == "-"


def test_step4_refusal_is_logged_with_status_and_error_code(caplog, upstream, browser, wallet):
    caplog.set_level(logging.WARNING)
    upstream.webtogame_result = (
        {"code": 3, "message": "free text 0xfeed",
         "details": [{"code": "ACCOUNT_ERROR_CODE_SOMETHING"}]}, {}, 400)
    msg3 = browser.sign_in_to_step3(wallet)
    r = browser.step4(wallet, msg3)
    assert r.status_code == 400
    assert "webtogame refused: HTTP 400, ACCOUNT_ERROR_CODE_SOMETHING | code 3" in caplog.text
    assert "free text" not in caplog.text
