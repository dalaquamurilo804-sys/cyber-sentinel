"""Servidor local do painel (só escuta em 127.0.0.1).

  GET  /                      painel
  GET  /api/execucoes         análises já feitas na pasta de saída
  GET  /api/execucao/<pasta>  resultado de uma análise
  GET  /api/verificar/<pasta> confere os hashes SHA-256
  GET  /api/exemplo           arquivos de teste (tests/fixtures)
  POST /api/analisar          {"arquivos": {...}, "parametros": {...}}
  GET  /saida/<pasta>/<arq>   baixa um arquivo gerado
"""
from __future__ import annotations

import json
import mimetypes
import re
import traceback
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlparse

from . import integrity, runner
from .metrics import Params

ROOT = Path(__file__).resolve().parent
PAINEL = ROOT / "web" / "painel.html"
FIXTURES = ROOT.parent / "tests" / "fixtures"
RUN_RE = re.compile(r"^\d{8}-\d{6}(?:-\d+)?$")
FILE_RE = re.compile(r"^(?:logs/)?[A-Za-z0-9._-]+$")
MAX_BODY = 200 * 1024 * 1024


def make_handler(out_dir: Path):
    class Handler(BaseHTTPRequestHandler):
        server_version = "CyberSentinel/1.0"

        def log_message(self, fmt, *args):  # silencioso, só erros
            pass

        def _send(self, status: int, body: bytes, ctype: str, extra: dict | None = None):
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, obj, status: int = 200):
            self._send(status, json.dumps(obj, ensure_ascii=False).encode("utf-8"),
                       "application/json; charset=utf-8")

        def _error(self, msg: str, status: int = 400):
            self._json({"erro": msg}, status)

        def _local_ok(self) -> bool:
            """Bloqueia DNS rebinding e CSRF: só aceita Host/Origin do próprio painel."""
            port = self.server.server_address[1]
            allowed = {f"127.0.0.1:{port}", f"localhost:{port}"}
            if self.headers.get("Host", "") not in allowed:
                return False
            origin = self.headers.get("Origin")
            return origin is None or origin in {f"http://{h}" for h in allowed}

        def _run_dir(self, name: str) -> Path | None:
            if not RUN_RE.match(name):
                return None
            d = out_dir / name
            return d if (d / "resultado.json").is_file() else None

        def do_GET(self):
            if not self._local_ok():
                return self._error("origem não permitida", 403)
            path = unquote(urlparse(self.path).path)
            try:
                if path in ("/", "/index.html"):
                    return self._send(200, PAINEL.read_bytes(), "text/html; charset=utf-8")
                if path == "/api/execucoes":
                    return self._json(self._list_runs())
                if path.startswith("/api/execucao/"):
                    d = self._run_dir(path.rsplit("/", 1)[1])
                    if not d:
                        return self._error("análise não encontrada", 404)
                    return self._send(200, (d / "resultado.json").read_bytes(), "application/json; charset=utf-8")
                if path.startswith("/api/verificar/"):
                    d = self._run_dir(path.rsplit("/", 1)[1])
                    if not d:
                        return self._error("análise não encontrada", 404)
                    res = integrity.verify_manifest(d)
                    return self._json({"arquivos": [{"arquivo": n, "status": s} for n, s in res],
                                       "integro": all(s == "OK" for _, s in res)})
                if path == "/api/exemplo":
                    return self._json(self._example())
                if path.startswith("/saida/"):
                    return self._download(path[len("/saida/"):])
                return self._error("rota não encontrada", 404)
            except Exception as exc:  # noqa: BLE001
                traceback.print_exc()
                return self._error(f"erro interno: {exc}", 500)

        def do_POST(self):
            if urlparse(self.path).path != "/api/analisar":
                return self._error("rota não encontrada", 404)
            if not self._local_ok():
                return self._error("origem não permitida", 403)
            if not self.headers.get("Content-Type", "").startswith("application/json"):
                return self._error("envie JSON (Content-Type: application/json)", 415)
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0 or length > MAX_BODY:
                return self._error("envio vazio ou maior que 200 MB", 413)
            try:
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                p = body.get("parametros", {})
                params = Params(float(p.get("tolerancia_s", 5)), float(p.get("corroboracao_s", 60)),
                                int(p.get("prioridade_sem_corroboracao", 1)))
                result, _ = runner.analyze_texts(
                    out_dir, body.get("arquivos", {}), params,
                    year=int(p.get("ano", 2026)), snort_utc_offset=float(p.get("snort_utc_offset", 0)),
                    example=bool(body.get("exemplo")))
                return self._json(result)
            except json.JSONDecodeError as exc:
                return self._error(f"JSON inválido: {exc.msg} (linha {exc.lineno})")
            except (ValueError, KeyError, TypeError) as exc:
                return self._error(str(exc))
            except Exception as exc:  # noqa: BLE001
                traceback.print_exc()
                return self._error(f"erro interno: {exc}", 500)

        def _list_runs(self):
            runs = []
            if out_dir.is_dir():
                for d in sorted(out_dir.iterdir(), reverse=True):
                    if d.is_dir() and RUN_RE.match(d.name) and (d / "metricas.json").is_file():
                        m = json.loads((d / "metricas.json").read_text(encoding="utf-8"))
                        runs.append({"pasta": d.name, "cenarios": m["total_cenarios"],
                                     "reducao_fp": m.get("reducao_fp"),
                                     "exemplo": (d / "logs" / "cenarios_cenarios.exemplo.json").exists()})
            return runs[:50]

        def _example(self):
            files = {"snort": "snort_alert_fast.txt", "cowrie": "cowrie.json", "cenarios": "cenarios.exemplo.json"}
            out = {}
            for k, name in files.items():
                p = FIXTURES / name
                if p.is_file():
                    out[k] = {"nome": name, "texto": p.read_text(encoding="utf-8")}
            if "cenarios" not in out:
                raise FileNotFoundError("tests/fixtures não encontrado")
            return out

        def _download(self, rel: str):
            parts = rel.split("/", 1)
            if len(parts) != 2 or not FILE_RE.match(parts[1]):
                return self._error("arquivo inválido", 400)
            d = self._run_dir(parts[0])
            f = (d / parts[1]) if d else None
            if not f or not f.is_file():
                return self._error("arquivo não encontrado", 404)
            ctype = mimetypes.guess_type(f.name)[0] or "application/octet-stream"
            return self._send(200, f.read_bytes(), ctype,
                              {"Content-Disposition": f'attachment; filename="{f.name}"'})

    return Handler


def serve(out_dir: Path, port: int = 8765) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    httpd = ThreadingHTTPServer(("127.0.0.1", port), make_handler(out_dir))
    print(f"Painel em http://127.0.0.1:{port}  (Ctrl+C para encerrar)")
    print(f"Análises gravadas em {out_dir.resolve()}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
