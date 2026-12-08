#!/usr/bin/env python3
"""确定性失败的 OpenAI 兼容 Chat Completions Mock LLM。

用于端到端验证 OCR 的 LLM 重试逻辑：

- 前 `--fail-count` 次请求返回 4xx/5xx 错误；
- 第 `--fail-count + 1` 次起，全部返回 200 正常补全。

这样可以按 `OCR_LLM_MAX_RETRIES` 的设置，观察 OCR 是否在
失败重试后最终成功，并配合 `--ocr-log-dir` 查看 OCR 子进程日志。

Run:
    python deterministic_mock_llm.py --port 8787 --fail-count 10 --text MOCK_OK

OCR 环境变量示例（WSL / Linux）：
    export OCR_LLM_URL=http://127.0.0.1:8787/v1/chat/completions
    export OCR_LLM_TOKEN=dummy
    export OCR_LLM_MODEL=mock-model
    export OCR_LLM_PROTOCOL=openai
    export OCR_LLM_MAX_RETRIES=10
    export OCR_LLM_RETRY_ALL_ERRORS=true
    export OCR_LLM_TIMEOUT=900
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DEFAULT_TEXT = "MOCK_OK"

# 循环使用的失败状态码（4xx/5xx），每次失败请求按顺序取下一个。
FAIL_CODES = [400, 401, 403, 404, 429, 500, 502, 503]


def chat_completion_body(model: str, text: str) -> dict:
    return {
        "id": "chatcmpl-mock",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": model,
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": text},
                "finish_reason": "stop",
            }
        ],
        "usage": {
            "prompt_tokens": 10,
            "completion_tokens": 5,
            "total_tokens": 15,
        },
    }


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "DeterministicMockLLM/1.0"

    def log_message(self, fmt, *args):  # noqa: A003 - silence default logging
        pass

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):  # noqa: N802 - http.server API
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length) if length else None  # consume request body

        index = self.server.request_count = self.server.request_count + 1
        fail_count = self.server.fail_count
        fail_codes = self.server.fail_codes
        model = self.server.model
        success_text = self.server.success_text

        if index <= fail_count:
            status = fail_codes[(index - 1) % len(fail_codes)]
            body = json.dumps(
                {"error": {"message": f"mock deterministic failure #{index}", "type": "mock_error", "code": status}}
            ).encode("utf-8")
            print(
                f"[mock] #{index} POST {self.path} -> {status} (fail phase, {fail_count} total)",
                flush=True,
            )
            self._send(status, body, "application/json")
            return

        print(f"[mock] #{index} POST {self.path} -> 200 ok (success phase)", flush=True)
        body = json.dumps(chat_completion_body(model, success_text)).encode("utf-8")
        self._send(200, body, "application/json")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument(
        "--fail-count",
        type=int,
        default=10,
        help="前 N 次请求返回错误，第 N+1 次起返回成功（默认 10）",
    )
    parser.add_argument(
        "--fail-codes",
        default=",".join(map(str, FAIL_CODES)),
        help="失败阶段循环使用的 HTTP 状态码，逗号分隔（默认 400,401,403,404,429,500,502,503）",
    )
    parser.add_argument(
        "--text",
        default=DEFAULT_TEXT,
        help="成功时返回的 assistant 文本（默认 MOCK_OK）",
    )
    parser.add_argument(
        "--model",
        default="mock-model",
        help="成功响应里填入的 model 字段（默认 mock-model）",
    )
    args = parser.parse_args()

    fail_codes = [int(c) for c in args.fail_codes.split(",") if c.strip()]
    if not fail_codes:
        print("--fail-codes 不能为空", file=sys.stderr)
        return 2
    for c in fail_codes:
        if c < 400 or c > 599:
            print(f"--fail-codes 中的 {c} 不在 400-599 范围内", file=sys.stderr)
            return 2

    server = ThreadingHTTPServer((args.host, args.port), Handler)
    server.fail_count = args.fail_count
    server.fail_codes = fail_codes
    server.model = args.model
    server.success_text = args.text
    server.request_count = 0
    print(
        f"[mock] listening on http://{args.host}:{args.port} "
        f"fail_count={args.fail_count} fail_codes={fail_codes}",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("[mock] stopping", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
