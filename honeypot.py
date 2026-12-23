#!/usr/bin/env python3
"""Honeypot — фейковый HTTP/SSH-приёмник для сбора попыток входа и сканирования.

Только стандартная библиотека Python 3.10+. По умолчанию слушает 127.0.0.1.
Запускайте только в собственной лаборатории/сети, где у вас есть разрешение.

События пишутся JSON-строками в лог; пароли не хранятся открытым текстом —
только префикс SHA-256 и длина (для корреляции попыток между собой).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import socket
import sys
import threading
import time
from collections import Counter
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

SCANNER_UA = ("sqlmap", "nmap", "masscan", "zgrab", "censys", "hydra", "curl/", "python-requests", "go-http-client")
SSH_BANNER = b"SSH-2.0-OpenSSH_8.9\r\n"

LOGIN_PAGE = """<!DOCTYPE html>
<html><head><title>Sign in</title></head><body>
<h1>Sign in</h1>
<form method="post" action="/login">
<label>Username <input name="username"></label><br>
<label>Password <input name="password" type="password"></label><br>
<button type="submit">Log in</button>
</form></body></html>"""


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class EventLog:
    def __init__(self, path: str):
        self.path = Path(path)
        self.events: list[dict] = []
        self._lock = threading.Lock()

    def append(self, event: dict) -> None:
        event.setdefault("time", now_iso())
        with self._lock:
            self.events.append(event)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(event, ensure_ascii=False) + "\n")


def is_scanner_ua(ua: str) -> bool:
    ua = ua.lower()
    return any(s in ua for s in SCANNER_UA)


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache/2.4.58"
    sys_version = ""

    def log_message(self, fmt, *args):  # тишина: пишем в JSON-лог сами
        pass

    def _send(self, code: int, body: str) -> None:
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.server.event_log.append({
            "type": "http_probe", "ip": self.client_address[0],
            "method": "GET", "path": self.path,
            "user_agent": self.headers.get("User-Agent", ""),
            "scanner_ua": is_scanner_ua(self.headers.get("User-Agent", "")),
        })
        if self.path.split("?")[0] in ("/", "/login", "/admin"):
            self._send(200, LOGIN_PAGE)
        else:
            self._send(404, "<html><body>Not Found</body></html>")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(length).decode("utf-8", errors="ignore") if length else ""
        form = parse_qs(body)
        username = (form.get("username") or [""])[0]
        password = (form.get("password") or [""])[0]
        self.server.event_log.append({
            "type": "http_login_attempt", "ip": self.client_address[0],
            "path": self.path, "username": username,
            "user_agent": self.headers.get("User-Agent", ""),
            "password_len": len(password),
            "password_sha256_prefix": hashlib.sha256(password.encode()).hexdigest()[:16] if password else "",
        })
        self._send(200, LOGIN_PAGE.replace("</form>", "</form><p>Invalid username or password.</p>"))


def make_http_server(host: str, port: int, event_log: EventLog) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer((host, port), Handler)
    server.event_log = event_log  # type: ignore[attr-defined]
    return server


class TcpBannerServer:
    """Эмуляция SSH-баннера: логирует подключение и первые байты клиента."""

    def __init__(self, host: str, port: int, event_log: EventLog):
        self.event_log = event_log
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((host, port))
        self.sock.listen(50)
        self.sock.settimeout(0.5)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=3)
        self.sock.close()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, addr = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn, addr), daemon=True).start()

    def _handle(self, conn: socket.socket, addr) -> None:
        preview = ""
        try:
            conn.settimeout(2.0)
            conn.sendall(SSH_BANNER)
            data = conn.recv(256)
            preview = data.decode("utf-8", errors="ignore").strip()[:120]
        except OSError:
            pass
        finally:
            conn.close()
        self.event_log.append({
            "type": "tcp_connection", "ip": addr[0], "remote_port": addr[1],
            "listener_port": self.port, "client_preview": preview,
        })


def print_summary(events: list[dict]) -> None:
    if not events:
        print("Событий нет.")
        return
    by_type = Counter(e["type"] for e in events)
    top_ip = Counter(e.get("ip", "?") for e in events).most_common(3)
    attempts = [e for e in events if e["type"] == "http_login_attempt"]
    print(f"Событий: {len(events)} " + ", ".join(f"{k}={v}" for k, v in by_type.most_common()))
    print("Топ IP: " + ", ".join(f"{ip} ({n})" for ip, n in top_ip))
    if attempts:
        print(f"Попыток входа: {len(attempts)}, уникальных пользователей: "
              f"{len({e.get('username') for e in attempts})}")
        for e in attempts:
            print(f"  {e.get('ip')} user={e.get('username')!r} "
                  f"pw_len={e.get('password_len')} pw_hash={e.get('password_sha256_prefix')}")


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Honeypot — сбор попыток входа и сканирования (только своя лаборатория!)")
    p.add_argument("--host", default="127.0.0.1", help="Адрес привязки (по умолчанию 127.0.0.1)")
    p.add_argument("--http-port", type=int, default=8080)
    p.add_argument("--tcp-port", type=int, default=2222)
    p.add_argument("--log", default="honeypot.log")
    p.add_argument("--duration", type=int, default=0, help="Секунд работы (0 — до Ctrl+C)")
    p.add_argument("--no-http", action="store_true")
    p.add_argument("--no-tcp", action="store_true")
    args = p.parse_args(argv)
    log = EventLog(args.log)
    http_server = None
    tcp_server = None
    try:
        if not args.no_http:
            http_server = make_http_server(args.host, args.http_port, log)
            threading.Thread(target=http_server.serve_forever, daemon=True).start()
            print(f"HTTP honeypot: http://{args.host}:{http_server.server_address[1]}/")
        if not args.no_tcp:
            tcp_server = TcpBannerServer(args.host, args.tcp_port, log)
            tcp_server.start()
            print(f"TCP/SSH banner listener: {args.host}:{tcp_server.port}")
        print(f"Лог событий: {args.log} (Ctrl+C — остановить)")
        deadline = time.time() + args.duration if args.duration else None
        while True:
            time.sleep(0.5)
            if deadline and time.time() >= deadline:
                break
    except KeyboardInterrupt:
        pass
    finally:
        if http_server:
            http_server.shutdown()
            http_server.server_close()
        if tcp_server:
            tcp_server.stop()
    print_summary(log.events)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
