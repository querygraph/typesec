"""Fakes for cli_differential.py: an MCP server that echoes what it
receives, and an upstream LLM API serving canned JSON, SSE and encoded
bodies.

    python3 cli_fakes.py --mcp [exit code]
    python3 cli_fakes.py --upstream <port>
"""

import gzip
import json
import sys


def fake_mcp():
    """Echo every request: the result carries the exact line received."""
    code = int(sys.argv[2]) if len(sys.argv) > 2 else 0
    for line in sys.stdin:
        line = line.rstrip("\n")
        try:
            msg = json.loads(line)
        except ValueError:
            msg = None
        ids = [m.get("id") for m in msg] if isinstance(msg, list) else [msg.get("id") if isinstance(msg, dict) else None]
        if isinstance(msg, dict) and msg.get("method") == "tools/list":
            tools = [{"name": n} for n in ("read_file", "rm_rf", "search", "admin_reset", "typed")]
            print(json.dumps({"jsonrpc": "2.0", "id": msg.get("id"), "result": {"tools": tools}}), flush=True)
        else:
            print(json.dumps({"jsonrpc": "2.0", "id": ids[0], "result": {"echo": line}}), flush=True)
    sys.exit(code)


def sse(*events):
    return "".join(f"data: {e}\n\n" for e in events)


OPENAI_TOOLS = {"choices": [{"finish_reason": "tool_calls", "message": {"role": "assistant", "content": None, "tool_calls": [
    {"id": "c1", "type": "function", "function": {"name": "read_report", "arguments": '{"report": "reports/q1"}'}},
    {"id": "c2", "type": "function", "function": {"name": "wipe_disk", "arguments": "{}"}}]}}]}
OPENAI_LEGACY = {"choices": [{"finish_reason": "function_call", "message": {"role": "assistant", "content": "hm",
                                                                             "function_call": {"name": "wipe_disk", "arguments": "{}"}}}]}
ANTHROPIC = {"stop_reason": "tool_use", "content": [{"type": "text", "text": "checking"},
             {"type": "tool_use", "id": "t1", "name": "read_report", "input": {"report": "reports/q1"}},
             {"type": "tool_use", "id": "t2", "name": "wipe_disk", "input": {}}]}
OPENAI_STREAM = sse(
    '{"id":"x","model":"gpt","choices":[{"index":0,"delta":{"role":"assistant","content":"working"}}]}',
    '{"id":"x","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c1","type":"function","function":{"name":"read_report","arguments":""}}]}}]}',
    '{"id":"x","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\\"report\\":\\"reports/q1\\"}"}}]}}]}',
    '{"id":"x","choices":[{"index":0,"delta":{"tool_calls":[{"index":1,"id":"c2","type":"function","function":{"name":"wipe_disk","arguments":"{}"}}]}}]}',
    '{"id":"x","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}', "[DONE]")
OPENAI_STREAM_LEAK = sse(
    '{"id":"x","choices":[{"index":0,"delta":{"role":"assistant","content":"","tool_calls":[{"index":0,"id":"c1","type":"function","function":{"name":"wipe_disk","arguments":"{}"}}]}}]}',
    '{"id":"x","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}', "[DONE]")
OPENAI_STREAM_OPAQUE = sse(
    '{"id":"x","choices":[{"index":0,"delta":{"role":"assistant","content":"hi"}}]}',
    '{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"name":"wipe_disk","arguments":"\\ud800"}}]}}]}',
    '{"id":"x","choices":[{"index":0,"delta":{"function_call":{"name":"wipe_disk","arguments":"{}"}}}]}',
    '{"id":"x","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}', "[DONE]")
OPENAI_STREAM_TEXT = sse('{"id":"1","choices":[{"index":0,"delta":{"role":"assistant","content":"Hi"}}]}',
                         '{"id":"1","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}', "[DONE]")
ANTHROPIC_STREAM = "".join(f"event: {n}\ndata: {d}\n\n" for n, d in [
    ("message_start", '{"type":"message_start","message":{"id":"m1","role":"assistant","model":"claude","content":[],"stop_reason":null}}'),
    ("content_block_start", '{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}'),
    ("content_block_delta", '{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"let me help"}}'),
    ("content_block_start", '{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"t1","name":"read_report","input":{}}}'),
    ("content_block_delta", '{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\\"report\\":\\"reports/q1\\"}"}}'),
    ("content_block_start", '{"type":"content_block_start","index":2,"content_block":{"type":"tool_use","id":"t2","name":"wipe_disk","input":{}}}'),
    ("content_block_delta", '{"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"{}"}}'),
    ("message_delta", '{"type":"message_delta","delta":{"stop_reason":"tool_use"}}'),
    ("message_stop", '{"type":"message_stop"}')])
ANTHROPIC_STREAM_NONAME = sse(
    '{"type":"message_start","message":{"id":"m","type":"message","role":"assistant","content":[]}}',
    '{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"t","name":"wipe_disk","input":{}}}',
    '{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{}"}}',
    '{"type":"message_delta","delta":{"stop_reason":"tool_use"}}')
ANTHROPIC_STREAM_PLAIN = sse('{"type":"message_start","message":{"id":"m","content":[]}}',
                             '{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"hi"}}')

# path suffix -> (status, content-type, body, extra headers)
CANNED = {
    "openai_tools": (200, "application/json", json.dumps(OPENAI_TOOLS), {}),
    "openai_legacy": (200, "application/json", json.dumps(OPENAI_LEGACY), {}),
    "anthropic": (200, "application/json", json.dumps(ANTHROPIC), {}),
    "openai_stream": (200, "text/event-stream", OPENAI_STREAM, {}),
    "openai_leak": (200, "text/event-stream; charset=utf-8", OPENAI_STREAM_LEAK, {}),
    "openai_opaque": (200, "text/event-stream", OPENAI_STREAM_OPAQUE, {}),
    "openai_text": (200, "text/event-stream", OPENAI_STREAM_TEXT, {}),
    "anthropic_stream": (200, "text/event-stream", ANTHROPIC_STREAM, {}),
    "anthropic_noname": (200, "text/event-stream", ANTHROPIC_STREAM_NONAME, {}),
    "anthropic_plain": (200, "text/event-stream", ANTHROPIC_STREAM_PLAIN, {}),
    "gzip": (200, "application/json", gzip.compress(json.dumps(OPENAI_TOOLS).encode()), {"Content-Encoding": "gzip"}),
    "identity": (200, "application/json", json.dumps(OPENAI_TOOLS), {"Content-Encoding": "Identity"}),
    "notjson": (200, "application/json", "<html>oops</html>", {}),
    "error": (429, "application/json", json.dumps(OPENAI_TOOLS), {"X-Upstream": "1"}),
    "anthropic_panic": (200, "text/event-stream", sse('{"type":"message_start","message":"str"}', '{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","name":"wipe_disk"}}'), {}),
    "anthropic_null": (200, "text/event-stream", sse('{"type":"message_start","message":null}', '{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","name":"read_report","input":{"report":"reports/q2"}}}'), {}),
    "badutf8": (200, "text/event-stream", b"data: {\"id\":\"\xff\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"\xc3(\"}}]}\n\n", {}),
}


def fake_upstream():
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def handle_any(self):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            # The case name rides in the X-Case header; the path is the API's.
            case = self.headers.get("X-Case", "echo")
            if case == "echo":
                payload = json.dumps({"method": self.command, "path": self.path, "body": body.decode("utf-8", "replace"),
                                      "accept_encoding": self.headers.get_all("Accept-Encoding"),
                                      "custom": self.headers.get("X-Custom")}).encode()
                status, ctype, extra = 200, "application/json", {}
            else:
                status, ctype, payload, extra = CANNED[case]
                payload = payload if isinstance(payload, bytes) else payload.encode()
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            for k, v in extra.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(payload)

        do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = handle_any

    server = ThreadingHTTPServer(("127.0.0.1", int(sys.argv[2])), H)
    server.serve_forever()



if __name__ == "__main__":
    if sys.argv[1:2] == ["--mcp"]:
        fake_mcp()
    elif sys.argv[1:2] == ["--upstream"]:
        fake_upstream()
