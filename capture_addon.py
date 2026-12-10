"""mitmproxy addon: records every request of the test browser."""
import base64, json, os, time

from mitmproxy import http

MAP = json.loads(os.environ.get("EXTTEST_LOCAL_MAP", "{}"))
OFFLINE = os.environ.get("EXTTEST_OFFLINE") == "1"
OUT = os.environ.get("EXTTEST_FLOWS", "flows.jsonl")
MAX_RESPONSE = 200_000


def _b64(data):
    return base64.b64encode(data or b"").decode()


def _body(message, limit=None):
    try:
        data = message.get_content(strict=False) or b""
    except Exception:
        data = message.raw_content or b""
    return data[:limit] if limit else data


class Capture:
    def __init__(self):
        self.out = open(OUT, "a", encoding="utf-8")

    def _write(self, record):
        self.out.write(json.dumps(record) + "\n")
        self.out.flush()

    def request(self, flow):
        req = flow.request
        flow.metadata["url"] = req.pretty_url
        flow.metadata["host"] = req.pretty_host
        if req.pretty_host in MAP:
            host_header = req.headers.get("Host")
            req.scheme, req.host, req.port = "http", "127.0.0.1", int(MAP[req.pretty_host])
            if host_header:
                req.headers["Host"] = host_header
            flow.metadata["local"] = True
        elif OFFLINE:
            flow.metadata["offline"] = True
            flow.response = http.Response.make(200, b"{}", {
                "Content-Type": "application/json",
                "Access-Control-Allow-Origin": req.headers.get("Origin", "*"),
                "Access-Control-Allow-Credentials": "true",
                "Access-Control-Allow-Headers": req.headers.get("Access-Control-Request-Headers", "*"),
                "Access-Control-Allow-Methods": req.headers.get("Access-Control-Request-Method", "*"),
            })

    def _record(self, flow, error=None):
        req, resp = flow.request, flow.response
        self._write({
            "kind": "http",
            "ts": req.timestamp_start,
            "method": req.method,
            "url": flow.metadata.get("url", req.pretty_url),
            "host": flow.metadata.get("host", req.pretty_host),
            "local": bool(flow.metadata.get("local")),
            "offline": bool(flow.metadata.get("offline")),
            "req_headers": [[k, v] for k, v in req.headers.items(multi=True)],
            "req_body": _b64(_body(req)),
            "status": resp.status_code if resp else None,
            "resp_headers": [[k, v] for k, v in resp.headers.items(multi=True)] if resp else [],
            "resp_body": _b64(_body(resp, MAX_RESPONSE)) if resp else "",
            "error": error,
        })

    def response(self, flow):
        if flow.websocket is None:
            self._record(flow)

    def error(self, flow):
        self._record(flow, error=str(flow.error) if flow.error else "error")

    def websocket_start(self, flow):
        self._record(flow)

    def websocket_message(self, flow):
        msg = flow.websocket.messages[-1]
        self._write({
            "kind": "websocket",
            "ts": msg.timestamp,
            "url": flow.metadata.get("url", flow.request.pretty_url),
            "host": flow.metadata.get("host", flow.request.pretty_host),
            "from_client": msg.from_client,
            "req_headers": [[k, v] for k, v in flow.request.headers.items(multi=True)],
            "content": _b64(msg.content),
        })


addons = [Capture()]
