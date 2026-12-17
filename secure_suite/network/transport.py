"""Verified HTTPS between the local clients and the SQLite relay."""

import base64
from collections.abc import Iterator
from contextlib import contextmanager
from http.client import HTTPException, HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import ssl
from threading import Thread

from ..auth.authentication import AuthenticationError, KeyConflictError
from ..messaging.messages import Envelope, MAX_WIRE_BYTES, _decode_base64, _unique_fields, valid_account
from .relay import DeliveryConflictError, RelayService
from .tls import local_contexts


def _fields(body: bytes, *names: str) -> dict[str, str]:
    data = json.loads(body.decode("utf-8"), object_pairs_hook=_unique_fields)
    if not isinstance(data, dict) or data.keys() != set(names):
        raise ValueError("Unexpected fields.")
    if not all(isinstance(value, str) for value in data.values()):
        raise ValueError("Expected text.")
    return data


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def send_error(self, code, message=None, explain=None):
        # The default HTML error page can echo the request line.
        self._reply(code, {"error": "Request rejected."})

    def _reply(self, status: int, result) -> None:
        body = json.dumps(result, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _body(self) -> bytes:
        lengths = self.headers.get_all("Content-Length", [])
        if "Transfer-Encoding" in self.headers or "Content-Encoding" in self.headers:
            raise ValueError("Expected an unencoded body.")
        if self.command in ("GET", "DELETE") and lengths in ([], ["0"]):
            return b""
        if len(lengths) != 1 or not re.fullmatch(r"[0-9]+", lengths[0]):
            raise ValueError("Expected one content length.")
        size = int(lengths[0])
        if size > MAX_WIRE_BYTES:
            raise OverflowError("Request too large.")
        if self.command not in ("POST", "PUT") or not size:
            raise ValueError("Unexpected body size.")
        if (len(self.headers.get_all("Content-Type", [])) != 1
                or self.headers.get_content_type() != "application/json"):
            raise ValueError("Expected JSON.")
        body = self.rfile.read(size)
        if len(body) != size:
            raise ValueError("Incomplete request.")
        return body

    def _token(self) -> str:
        headers = self.headers.get_all("Authorization", [])
        if len(headers) != 1 or not headers[0].startswith("Bearer "):
            raise AuthenticationError("Invalid session.")
        return headers[0][7:]

    def _dispatch(self) -> tuple[int, object]:
        service = self.server.service
        route = self.command, self.path
        body = self._body()
        if route == ("POST", "/accounts"):
            data = _fields(body, "username", "password", "public_der")
            service.register(data["username"], data["password"], _decode_base64(data["public_der"]))
            return 201, {}
        if route == ("POST", "/sessions"):
            data = _fields(body, "username", "password")
            return 201, {"token": service.login(data["username"], data["password"])}
        if route == ("GET", "/sessions/current"):
            return 200, {"username": service.resolve(self._token())}
        if route == ("DELETE", "/sessions/current"):
            service.logout(self._token())
            return 200, {}
        if self.command == "GET" and self.path.startswith("/keys/"):
            public_der = service.lookup(self._token(), self.path[len("/keys/"):])
            return 200, {"public_der": base64.b64encode(public_der).decode("ascii")}
        if route == ("PUT", "/keys/me"):
            data = _fields(body, "password", "public_der", "expected_key_id")
            service.replace_key(
                self._token(), data["password"], _decode_base64(data["public_der"]),
                expected_key_id=data["expected_key_id"],
            )
            return 200, {}
        if route == ("POST", "/messages"):
            created = service.post(self._token(), Envelope.from_json(body))
            return (201 if created else 200), {}
        if route == ("GET", "/inbox"):
            return 200, [json.loads(item.to_json()) for item in service.inbox(self._token())]
        return 404, {"error": "Unknown route."}

    def _handle(self) -> None:
        try:
            status, result = self._dispatch()
        except AuthenticationError:
            status, result = 401, {"error": "Authentication failed."}
        except (KeyConflictError, DeliveryConflictError):
            status, result = 409, {"error": "Conflict."}
        except OverflowError:
            status, result = 413, {"error": "Request too large."}
        except (ValueError, RecursionError):
            status, result = 400, {"error": "Invalid request."}
        except Exception:
            status, result = 500, {"error": "Relay unavailable."}
        self._reply(status, result)

    do_POST = do_PUT = do_GET = do_DELETE = _handle


class _Server(ThreadingHTTPServer):
    # Wait for active database transactions to finish before closing the relay.
    daemon_threads = False

    def __init__(self, service: RelayService, context: ssl.SSLContext):
        self.service = service
        self.context = context
        super().__init__(("127.0.0.1", 0), _Handler)

    def get_request(self):
        sock, address = super().get_request()
        sock.settimeout(5)
        # Let the worker handle TLS so a stalled client cannot block new connections.
        return self.context.wrap_socket(sock, server_side=True, do_handshake_on_connect=False), address

    def handle_error(self, request, client_address):
        # A failed handshake or disconnected client must not print a traceback.
        pass


class RelayClient:
    """A shareable client. Every call opens and closes its own verified connection."""

    def __init__(self, host: str, port: int, context: ssl.SSLContext):
        self.host, self.port, self.context = host, port, context
        self._check_tls()

    def _check_tls(self) -> None:
        if (not self.context.check_hostname or self.context.verify_mode != ssl.CERT_REQUIRED
                or self.context.minimum_version < ssl.TLSVersion.TLSv1_3):
            raise ValueError("TLS 1.3 and verified server identity are required.")

    def _request(self, method: str, path: str, token: str | None = None, data=None):
        self._check_tls()
        headers = {}
        if token is not None:
            if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
                raise AuthenticationError("Invalid session.")
            headers["Authorization"] = f"Bearer {token}"
        body = None
        if data is not None:
            headers["Content-Type"] = "application/json"
            body = (data.to_json() if isinstance(data, Envelope) else json.dumps(data)).encode("utf-8")
        connection = HTTPSConnection(self.host, self.port, context=self.context, timeout=30)
        try:
            connection.request(method, path, body, headers)
            response = connection.getresponse()
            status, raw = response.status, response.read()
        except HTTPException as exc:
            raise OSError("Incomplete relay response.") from exc
        finally:
            connection.close()

        # Only a definite rejection should trigger a pending key rollback.
        if status == 401:
            raise AuthenticationError("Authentication failed.")
        if status == 409 and path == "/keys/me":
            raise KeyConflictError("The current key changed during rotation.")
        if status == 409 and path == "/messages":
            raise DeliveryConflictError("Message ID conflict or recipient key changed.")
        if 400 <= status < 500:
            if path == "/accounts":
                raise ValueError("Invalid registration or account already registered.")
            if path.startswith("/keys/") and method == "GET":
                raise ValueError("Public key unavailable.")
            raise ValueError("Relay rejected the request.")
        if status not in (200, 201):
            raise OSError("Relay unavailable. The request may have been committed.")
        try:
            result = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_fields)
        except (ValueError, RecursionError):
            raise OSError("Invalid relay response.") from None
        return status, result

    def register(self, username: str, password: str, public_der: bytes) -> None:
        self._request("POST", "/accounts", data={
            "username": username, "password": password,
            "public_der": base64.b64encode(public_der).decode("ascii"),
        })

    def login(self, username: str, password: str) -> str:
        _, data = self._request("POST", "/sessions", data={"username": username, "password": password})
        return data["token"]

    def resolve(self, token: str) -> str:
        _, data = self._request("GET", "/sessions/current", token)
        return data["username"]

    def logout(self, token: str) -> None:
        self._request("DELETE", "/sessions/current", token)

    def lookup(self, token: str, username: str) -> bytes:
        if not valid_account(username):
            raise ValueError("Invalid account name.")
        _, data = self._request("GET", f"/keys/{username}", token)
        return _decode_base64(data["public_der"])

    def replace_key(
        self, token: str, password: str, new_public_der: bytes, *, expected_key_id: str
    ) -> None:
        self._request("PUT", "/keys/me", token, {
            "password": password, "public_der": base64.b64encode(new_public_der).decode("ascii"),
            "expected_key_id": expected_key_id,
        })

    def post(self, token: str, envelope: Envelope) -> bool:
        status, _ = self._request("POST", "/messages", token, envelope)
        return status == 201

    def inbox(self, token: str) -> list[Envelope]:
        _, data = self._request("GET", "/inbox", token)
        return [Envelope.from_json(json.dumps(item)) for item in data]


@contextmanager
def local_relay(db_path: Path) -> Iterator[RelayClient]:
    """Run a TLS relay on a free loopback port for the duration of the context."""
    server_context, client_context = local_contexts()
    with _Server(RelayService(db_path), server_context) as server:
        thread = Thread(target=server.serve_forever, args=(0.05,), name="HTTPS relay")
        thread.start()
        try:
            yield RelayClient(*server.server_address, client_context)
        finally:
            server.shutdown()
            thread.join()
