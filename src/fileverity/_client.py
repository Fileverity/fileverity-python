from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import random
import re
import time
import uuid
from pathlib import Path
from typing import IO, Any, Dict, Iterator, Mapping, Optional, Tuple, Union

import httpx

__version__ = "0.1.0"

FileInput = Union[str, "os.PathLike[str]", bytes, IO[bytes]]

DIRECT_BYTES = 4 * 1024 * 1024
FILE_ID = re.compile(r"^file_[0-9A-Za-z]{24}$")
TERMINAL = {"succeeded", "failed", "canceled"}
CONTENT_TYPES = {
    "jpg": "image/jpeg", "jpeg": "image/jpeg", "png": "image/png", "webp": "image/webp",
    "pdf": "application/pdf", "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "doc": "application/msword", "rtf": "application/rtf", "odt": "application/vnd.oasis.opendocument.text",
    "pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation", "txt": "text/plain",
    "mp3": "audio/mpeg", "wav": "audio/wav", "m4a": "audio/mp4", "aac": "audio/aac", "ogg": "audio/ogg", "oga": "audio/ogg",
    "opus": "audio/ogg", "flac": "audio/flac", "webm": "audio/webm", "amr": "audio/amr", "3gp": "audio/3gpp",
    "mp4": "video/mp4", "mov": "video/quicktime", "mkv": "video/x-matroska",
}


class FileverityError(Exception):
    def __init__(self, status: int, error: Mapping[str, Any]) -> None:
        self.status = status
        self.type: str = error.get("type") or ("api_error" if status else "connection_error")
        self.code: str = error.get("code") or (str(status) if status else "connection_error")
        self.message: str = error.get("message") or f"Request failed with status {status}"
        self.param: Optional[str] = error.get("param")
        self.request_id: Optional[str] = error.get("request_id")
        super().__init__(self.message)


class WebhookVerificationError(Exception):
    pass


def _type_of(name: Optional[str]) -> Optional[str]:
    return CONTENT_TYPES.get(Path(name).suffix[1:].lower()) if name else None


def _sniff(data: bytes) -> Optional[str]:
    if data[:2] == b"\xff\xd8":
        return "image/jpeg"
    if data[1:4] == b"PNG":
        return "image/png"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    if data[:4] == b"RIFF" and data[8:12] == b"WAVE":
        return "audio/wav"
    if data[:4] == b"%PDF":
        return "application/pdf"
    if data[:3] == b"ID3" or (len(data) > 1 and data[0] == 0xFF and data[1] & 0xE0 == 0xE0):
        return "audio/mpeg"
    if data[:4] == b"fLaC":
        return "audio/flac"
    if data[:4] == b"OggS":
        return "audio/ogg"
    if data[4:8] == b"ftyp":
        return "video/mp4"
    return None


def _is_link(value: Any) -> bool:
    return isinstance(value, str) and bool(re.match(r"^https?://", value, re.I))


def verify_webhook(payload: Union[str, bytes], headers: Mapping[str, str], secret: str, tolerance: int = 300) -> Dict[str, Any]:
    lowered = {key.lower(): value for key, value in headers.items()}
    message_id, timestamp, signatures = lowered.get("webhook-id"), lowered.get("webhook-timestamp"), lowered.get("webhook-signature")
    if not message_id or not timestamp or not signatures:
        raise WebhookVerificationError("Missing webhook-id, webhook-timestamp or webhook-signature header")
    if not timestamp.isdigit() or abs(time.time() - int(timestamp)) > tolerance:
        raise WebhookVerificationError("Timestamp outside the tolerance")
    body = payload.decode() if isinstance(payload, bytes) else payload
    key = base64.b64decode(secret[len("whsec_"):] if secret.startswith("whsec_") else secret)
    expected = hmac.new(key, f"{message_id}.{timestamp}.{body}".encode(), hashlib.sha256).digest()
    for entry in signatures.split(" "):
        version, _, signature = entry.partition(",")
        try:
            given = base64.b64decode(signature)
        except ValueError:
            continue
        if version == "v1" and hmac.compare_digest(given, expected):
            return json.loads(body)
    raise WebhookVerificationError("No matching signature")


class Fileverity:
    def __init__(self, api_key: Optional[str] = None, *, base_url: Optional[str] = None, timeout: float = 180.0, max_retries: int = 2, http_client: Optional[httpx.Client] = None) -> None:
        api_key = api_key or os.environ.get("FILEVERITY_API_KEY")
        if not api_key:
            raise ValueError("Missing API key. Pass api_key or set FILEVERITY_API_KEY. Create a key at https://fileverity.com/console/keys")
        self._api_key = api_key
        self.base_url = (base_url or os.environ.get("FILEVERITY_BASE_URL") or "https://api.fileverity.com/v1").rstrip("/")
        self.max_retries = max_retries
        self._http = http_client or httpx.Client(timeout=timeout)
        self.text = Text(self)
        self.images = Images(self)
        self.documents = Documents(self)
        self.audio = Audio(self)
        self.files = Files(self)
        self.analyses = Analyses(self)
        self.models = Models(self)
        self.balance = Balance(self)

    def __enter__(self) -> "Fileverity":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def close(self) -> None:
        self._http.close()

    def request(self, method: str, path: str, *, json: Any = None, files: Any = None, data: Any = None, params: Optional[Mapping[str, Any]] = None, headers: Optional[Mapping[str, str]] = None, binary: bool = False) -> Any:
        sent = {"Authorization": f"Bearer {self._api_key}", "User-Agent": f"fileverity-python/{__version__}", **(headers or {})}
        if method == "POST" and not any(name.lower() == "idempotency-key" for name in sent):
            sent["Idempotency-Key"] = str(uuid.uuid4())
        query = {name: value for name, value in (params or {}).items() if value is not None}
        if isinstance(json, dict):
            json = {name: value for name, value in json.items() if value is not None}
        attempt = 0
        while True:
            response: Optional[httpx.Response] = None
            try:
                response = self._http.request(method, self.base_url + path, json=json, files=files, data=data, params=query, headers=sent)
                if response.is_success:
                    return response.content if binary else response.json()
                try:
                    problem = response.json().get("error") or {}
                except ValueError:
                    problem = {}
                problem.setdefault("request_id", response.headers.get("x-request-id"))
            except httpx.TransportError as error:
                problem = {"message": str(error)}
            status = response.status_code if response is not None else 0
            retry = status == 0 or status >= 500 or problem.get("code") in ("rate_limited", "idempotency_in_progress")
            if not retry or attempt >= self.max_retries:
                raise FileverityError(status, problem)
            try:
                wait = float(response.headers.get("retry-after", 0)) if response is not None else 0.0
            except ValueError:
                wait = 0.0
            time.sleep(wait if wait > 0 else min(8.0, 0.5 * 2 ** attempt) * random.uniform(0.75, 1.25))
            attempt += 1

    def _read(self, file: FileInput, filename: Optional[str], content_type: Optional[str]) -> Tuple[bytes, Optional[str], Optional[str]]:
        if isinstance(file, bytes):
            data, name = file, filename
        elif isinstance(file, (str, os.PathLike)):
            path = Path(file)
            data, name = path.read_bytes(), filename or path.name
        else:
            data, name = file.read(), filename or (Path(str(getattr(file, "name", ""))).name or None)
        return data, name, content_type or _type_of(name) or _sniff(data)

    def _reference(self, file: FileInput, filename: Optional[str], content_type: Optional[str], endpoint: Optional[str] = None, fields: Optional[Mapping[str, Optional[str]]] = None) -> Tuple[str, Any]:
        if isinstance(file, str) and FILE_ID.match(file):
            return "file", file
        if _is_link(file):
            return "file", self.files.create(file, filename=filename)["id"]
        data, name, kind = self._read(file, filename, content_type)
        if endpoint and len(data) <= DIRECT_BYTES:
            form = {key: value for key, value in (fields or {}).items() if value is not None}
            return "result", self.request("POST", endpoint, files={"file": (name or "upload", data, kind or "application/octet-stream")}, data=form)
        return "file", self.files.upload(data, filename=name, content_type=kind)["id"]


class _Resource:
    def __init__(self, client: Fileverity) -> None:
        self._client = client


class Text(_Resource):
    def detect(self, text: Optional[str] = None, *, file: Optional[FileInput] = None, language: Optional[str] = None, model: Optional[str] = None, filename: Optional[str] = None, content_type: Optional[str] = None) -> Dict[str, Any]:
        if (text is None) == (file is None):
            raise ValueError("Pass either text or file")
        if text is not None:
            return self._client.request("POST", "/text/detections", json={"text": text, "language": language, "model": model})
        kind, value = self._client._reference(file, filename, content_type, "/text/detections", {"language": language, "model": model})
        if kind == "result":
            return value
        return self._client.request("POST", "/text/detections", json={"file": value, "language": language, "model": model})

    def grammar(self, text: str, *, language: Optional[str] = None, model: Optional[str] = None) -> Dict[str, Any]:
        return self._client.request("POST", "/text/grammar", json={"text": text, "language": language, "model": model})

    def plagiarism(self, text: str, *, language: Optional[str] = None, model: Optional[str] = None) -> Dict[str, Any]:
        return self._client.request("POST", "/text/plagiarism", json={"text": text, "language": language, "model": model})


class Images(_Resource):
    def detect(self, file: FileInput, *, model: Optional[str] = None, filename: Optional[str] = None, content_type: Optional[str] = None) -> Dict[str, Any]:
        kind, value = self._client._reference(file, filename, content_type, "/images/detections", {"model": model})
        if kind == "result":
            return value
        return self._client.request("POST", "/images/detections", json={"file": value, "model": model})

    def verify(self, file: FileInput, **options: Any) -> Dict[str, Any]:
        return self._client.analyses.create_and_wait(model="vereye-2", file=file, **options)


class Documents(_Resource):
    def verify(self, file: FileInput, **options: Any) -> Dict[str, Any]:
        return self._client.analyses.create_and_wait(model="veread-1", file=file, **options)


class Audio(_Resource):
    def detect(self, file: FileInput, *, model: Optional[str] = None, filename: Optional[str] = None, content_type: Optional[str] = None) -> Dict[str, Any]:
        kind, value = self._client._reference(file, filename, content_type, "/audio/detections", {"model": model})
        if kind == "result":
            return value
        return self._client.request("POST", "/audio/detections", json={"file": value, "model": model})


class Files(_Resource):
    def create(self, file: FileInput, *, filename: Optional[str] = None, content_type: Optional[str] = None) -> Dict[str, Any]:
        if _is_link(file):
            return self._client.request("POST", "/files", json={"url": file, **({"filename": filename} if filename else {})})
        data, name, kind = self._client._read(file, filename, content_type)
        return self.upload(data, filename=name, content_type=kind)

    def upload(self, data: bytes, *, filename: Optional[str] = None, content_type: Optional[str] = None) -> Dict[str, Any]:
        if len(data) <= DIRECT_BYTES:
            return self._client.request("POST", "/files", files={"file": (filename or "upload", data, content_type or "application/octet-stream")})
        if not content_type:
            raise ValueError("Cannot tell the file type. Pass content_type, for example application/pdf.")
        created = self._client.request("POST", "/files", json={"filename": filename, "content_type": content_type, "bytes": len(data)})
        upload = created.get("upload")
        if not upload or upload.get("test"):
            return created
        response = self._client._http.put(upload["url"], content=data, headers=upload["headers"])
        if not response.is_success:
            raise FileverityError(response.status_code, {"code": "upload_failed", "message": f"The upload to storage failed with status {response.status_code}"})
        return {**created, "status": "uploaded"}

    def retrieve(self, file_id: str) -> Dict[str, Any]:
        return self._client.request("GET", f"/files/{file_id}")

    def delete(self, file_id: str) -> Dict[str, Any]:
        return self._client.request("DELETE", f"/files/{file_id}")


class Analyses(_Resource):
    def create(self, *, model: str, file: FileInput, metadata: Optional[Mapping[str, str]] = None, password: Optional[str] = None, locale: Optional[str] = None, wait: int = 60, filename: Optional[str] = None, content_type: Optional[str] = None) -> Dict[str, Any]:
        _, file_id = self._client._reference(file, filename, content_type)
        body: Dict[str, Any] = {"model": model, "file": file_id}
        if metadata:
            body["metadata"] = dict(metadata)
        if password or locale:
            body["options"] = {key: value for key, value in (("password", password), ("locale", locale)) if value}
        return self._client.request("POST", "/analyses", json=body, headers={"Prefer": f"wait={min(60, wait)}"} if wait > 0 else None)

    def create_and_wait(self, *, interval: float = 3.0, timeout: float = 900.0, **params: Any) -> Dict[str, Any]:
        analysis = self.create(**params)
        return analysis if analysis["status"] in TERMINAL else self.wait(analysis["id"], interval=interval, timeout=timeout)

    def wait(self, analysis_id: str, *, interval: float = 3.0, timeout: float = 900.0) -> Dict[str, Any]:
        deadline = time.monotonic() + timeout
        while True:
            analysis = self.retrieve(analysis_id)
            if analysis["status"] in TERMINAL:
                return analysis
            if time.monotonic() + interval > deadline:
                raise FileverityError(0, {"code": "wait_timeout", "message": f"Analysis {analysis_id} is still processing; call analyses.wait again later"})
            time.sleep(interval)

    def retrieve(self, analysis_id: str) -> Dict[str, Any]:
        return self._client.request("GET", f"/analyses/{analysis_id}")

    def list(self, *, limit: Optional[int] = None, type: Optional[str] = None, starting_after: Optional[str] = None) -> Dict[str, Any]:
        return self._client.request("GET", "/analyses", params={"limit": limit, "type": type, "starting_after": starting_after})

    def iterate(self, *, limit: Optional[int] = None, type: Optional[str] = None) -> Iterator[Dict[str, Any]]:
        cursor: Optional[str] = None
        while True:
            page = self.list(limit=limit, type=type, starting_after=cursor)
            yield from page["data"]
            if not page.get("has_more") or not page.get("next_cursor"):
                return
            cursor = page["next_cursor"]

    def cancel(self, analysis_id: str) -> Dict[str, Any]:
        return self._client.request("POST", f"/analyses/{analysis_id}/cancel")

    def report(self, analysis_id: str, *, locale: Optional[str] = None) -> bytes:
        return self._client.request("GET", f"/analyses/{analysis_id}/report.pdf", params={"locale": locale}, binary=True)


class Models(_Resource):
    def list(self) -> Dict[str, Any]:
        return self._client.request("GET", "/models")

    def retrieve(self, model: str) -> Dict[str, Any]:
        return self._client.request("GET", f"/models/{model}")


class Balance(_Resource):
    def retrieve(self) -> Dict[str, Any]:
        return self._client.request("GET", "/balance")
