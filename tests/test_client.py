import base64
import hashlib
import hmac
import json
import time

import httpx
import pytest

from fileverity import Fileverity, FileverityError, WebhookVerificationError, verify_webhook

KEY = "fv_test_" + "a" * 40


def client_with(*replies):
    calls = []
    queue = list(replies)

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        status, body, headers = queue.pop(0)
        content = body if isinstance(body, bytes) else json.dumps(body).encode()
        return httpx.Response(status, content=content, headers={"content-type": "application/json", **headers})

    return Fileverity(KEY, http_client=httpx.Client(transport=httpx.MockTransport(handler))), calls


def body(request):
    return json.loads(request.content)


def test_requires_key(monkeypatch):
    monkeypatch.delenv("FILEVERITY_API_KEY", raising=False)
    with pytest.raises(ValueError):
        Fileverity()


def test_text_detection_sends_key_idempotency_and_version():
    client, calls = client_with((200, {"id": "tdt_1", "verdict": "human"}, {}))
    assert client.text.detect("hello world", language="en")["verdict"] == "human"
    request = calls[0]
    assert str(request.url) == "https://api.fileverity.com/v1/text/detections"
    assert request.headers["authorization"] == f"Bearer {KEY}"
    assert len(request.headers["idempotency-key"]) == 36
    assert request.headers["user-agent"].startswith("fileverity-python/")
    assert body(request) == {"text": "hello world", "language": "en"}


def test_retries_with_the_same_idempotency_key():
    client, calls = client_with(
        (429, {"error": {"code": "rate_limited"}}, {"retry-after": "0.01"}),
        (503, {"error": {"code": "service_unavailable"}}, {"retry-after": "0.01"}),
        (200, {"id": "tgr_1"}, {}),
    )
    client.text.grammar("Some text to check.")
    assert len(calls) == 3
    assert len({call.headers["idempotency-key"] for call in calls}) == 1


def test_client_errors_raise_at_once():
    client, calls = client_with((400, {"error": {"type": "invalid_request_error", "code": "text_too_short", "message": "Too short", "param": "text", "request_id": "req_1"}}, {}))
    with pytest.raises(FileverityError) as caught:
        client.text.detect("hi")
    assert (caught.value.status, caught.value.code, caught.value.request_id, caught.value.param) == (400, "text_too_short", "req_1", "text")
    assert len(calls) == 1


def test_small_files_go_with_the_check():
    client, calls = client_with((200, {"id": "imd_1"}, {}))
    client.images.detect(b"\x89PNG\r\n\x1a\nrest", filename="photo.png")
    assert len(calls) == 1
    assert calls[0].url.path == "/v1/images/detections"
    assert b'filename="photo.png"' in calls[0].content and b"image/png" in calls[0].content


def test_links_are_imported_then_checked():
    file_id = "file_" + "b" * 24
    client, calls = client_with((201, {"id": file_id, "status": "uploaded"}, {}), (200, {"id": "aud_1"}, {}))
    client.audio.detect("https://example.com/call.mp3")
    assert body(calls[0]) == {"url": "https://example.com/call.mp3"}
    assert body(calls[1]) == {"file": file_id}


def test_large_files_use_the_presigned_upload_and_wait():
    file_id = "file_" + "d" * 24
    pdf = b"%PDF-1.7" + b"0" * (4 * 1024 * 1024)
    client, calls = client_with(
        (201, {"id": file_id, "status": "pending", "upload": {"url": "https://storage.example/put", "method": "PUT", "headers": {"content-type": "application/pdf"}, "expires_at": 1}}, {}),
        (200, {}, {}),
        (202, {"id": "an_1", "status": "processing"}, {}),
        (200, {"id": "an_1", "status": "succeeded", "summary": {"level": "L1"}}, {}),
    )
    analysis = client.documents.verify(pdf, locale="fr", interval=0.01)
    assert body(calls[0]) == {"content_type": "application/pdf", "bytes": len(pdf)}
    assert str(calls[1].url) == "https://storage.example/put" and "authorization" not in calls[1].headers
    assert body(calls[2]) == {"model": "veread-1", "file": file_id, "options": {"locale": "fr"}}
    assert calls[2].headers["prefer"] == "wait=60"
    assert analysis["status"] == "succeeded"


def test_iterate_follows_the_cursor():
    client, calls = client_with(
        (200, {"data": [{"id": "an_1"}, {"id": "an_2"}], "has_more": True, "next_cursor": "an_2"}, {}),
        (200, {"data": [{"id": "an_3"}], "has_more": False, "next_cursor": None}, {}),
    )
    assert [item["id"] for item in client.analyses.iterate(limit=2)] == ["an_1", "an_2", "an_3"]
    assert calls[1].url.params["starting_after"] == "an_2"


def test_report_bytes_and_balance():
    client, _ = client_with((200, b"%PDF-1.7", {}), (200, {"object": "balance", "credits": 40}, {}))
    assert client.analyses.report("an_1", locale="de") == b"%PDF-1.7"
    assert client.balance.retrieve()["credits"] == 40


def test_webhook_signatures():
    raw = b"secret-key-bytes"
    secret = "whsec_" + base64.b64encode(raw).decode()
    payload = json.dumps({"id": "evt_1", "type": "analysis.completed"})
    timestamp = str(int(time.time()))
    signature = base64.b64encode(hmac.new(raw, f"evt_1.{timestamp}.{payload}".encode(), hashlib.sha256).digest()).decode()
    headers = {"Webhook-Id": "evt_1", "webhook-timestamp": timestamp, "webhook-signature": f"v1,bogus v1,{signature}"}
    assert verify_webhook(payload, headers, secret)["type"] == "analysis.completed"
    with pytest.raises(WebhookVerificationError):
        verify_webhook(payload + " ", headers, secret)
    with pytest.raises(WebhookVerificationError):
        verify_webhook(payload, {**headers, "webhook-timestamp": str(int(timestamp) - 3600)}, secret)
