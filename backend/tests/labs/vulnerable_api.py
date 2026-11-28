"""Intentionally vulnerable (and a hardened twin) local API used ONLY for integration tests.

Never deploy this. It binds to 127.0.0.1 in tests and contains deliberate flaws:
missing auth, BOLA, BFLA, excessive data exposure, SQL error leakage, template evaluation,
CRLF header injection, open redirect, reflected CORS with credentials, verbose errors,
unbounded pagination, JWT 'alg: none' acceptance, an undocumented old API version.
"""

from __future__ import annotations

import base64
import json
import re
import sqlite3
import traceback

import jwt
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, PlainTextResponse, RedirectResponse, Response

LAB_SECRET = "lab-only-signing-secret-not-for-production"


def make_token(sub: str, role: str = "user") -> str:
    return jwt.encode({"sub": sub, "role": role}, LAB_SECRET, algorithm="HS256")


ALICE = make_token("1")
BOB = make_token("2")
ADMIN = make_token("99", "admin")

USERS = {
    "1": {"id": 1, "name": "Alice", "email": "alice@lab.test", "password_hash": "$argon2id$lab1"},
    "2": {"id": 2, "name": "Bob", "email": "bob@lab.test", "password_hash": "$argon2id$lab2"},
    "99": {"id": 99, "name": "Admin", "email": "admin@lab.test", "password_hash": "$argon2id$x"},
}
ORDERS = [{"id": i, "item": f"widget-{i}", "qty": 1} for i in range(1, 5001)]


def _db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE products (id INTEGER, name TEXT)")
    conn.executemany("INSERT INTO products VALUES (?, ?)", [(1, "widget"), (2, "gadget")])
    return conn


def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def make_app(hardened: bool = False) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    def principal(request: Request) -> dict | None:
        auth = request.headers.get("authorization", "")
        if not auth.lower().startswith("bearer "):
            return None
        token = auth[7:]
        try:
            header = json.loads(_b64d(token.split(".")[0]))
            if header.get("alg") == "none" and not hardened:
                return json.loads(_b64d(token.split(".")[1]))  # VULN: unsigned tokens accepted
            return jwt.decode(token, LAB_SECRET, algorithms=["HS256"])
        except Exception:
            return None

    @app.middleware("http")
    async def headers_mw(request: Request, call_next):
        try:
            response = await call_next(request)
        except Exception:
            if hardened:
                return JSONResponse({"error": "internal error"}, status_code=500)
            return PlainTextResponse(traceback.format_exc(), status_code=500)
        origin = request.headers.get("origin")
        if hardened:
            response.headers["X-Content-Type-Options"] = "nosniff"
            response.headers["Cache-Control"] = "no-store"
            response.headers["RateLimit-Limit"] = "100"
            if origin == "https://app.lab.test":
                response.headers["Access-Control-Allow-Origin"] = origin
        else:
            response.headers["Server"] = "LabServer/1.4.2"
            response.headers["X-Powered-By"] = "FastAPI-Lab/0.1"
            if origin:
                response.headers["Access-Control-Allow-Origin"] = origin  # VULN: reflection
                response.headers["Access-Control-Allow-Credentials"] = "true"
        return response

    def deny() -> JSONResponse:
        return JSONResponse({"error": "unauthorized"}, status_code=401)

    @app.get("/api/v2/health")
    def health():
        return {"status": "ok"}

    @app.get("/api/v2/me")
    def me(request: Request):
        p = principal(request)
        if not p:
            return deny()
        user = USERS.get(str(p.get("sub")))
        return {k: v for k, v in (user or {}).items() if k != "password_hash"}

    @app.get("/api/v2/users/{user_id}")
    def get_user(user_id: str, request: Request):
        p = principal(request)
        if not p:
            return deny()
        if hardened and str(p.get("sub")) != user_id and p.get("role") != "admin":
            return JSONResponse({"error": "forbidden"}, status_code=403)
        user = USERS.get(user_id)
        if user is None:
            return JSONResponse({"error": "not found"}, status_code=404)
        if hardened:
            return {k: v for k, v in user.items() if k != "password_hash"}
        return user  # VULN: BOLA + password_hash exposure

    @app.get("/api/v1/users/{user_id}")
    def old_user(user_id: str):
        if hardened:
            return JSONResponse({"error": "gone"}, status_code=410)
        return USERS.get(user_id, {})  # VULN: old, undocumented, unauthenticated version

    @app.get("/api/v2/orders")
    def orders(request: Request, limit: int = 20):
        if hardened:
            if not principal(request):
                return deny()
            limit = min(limit, 100)
        return {"items": ORDERS[:limit]}  # VULN: no auth + unbounded limit

    @app.get("/api/v2/admin/stats")
    def admin_stats(request: Request):
        p = principal(request)
        if not p:
            return deny()
        if hardened and p.get("role") != "admin":
            return JSONResponse({"error": "forbidden"}, status_code=403)
        return {"users": len(USERS), "revenue": 12345}  # VULN: any user is "admin"

    @app.get("/api/v2/products")
    def products(request: Request, q: str = ""):
        if not principal(request):
            return deny()
        conn = _db()
        try:
            if hardened:
                rows = conn.execute("SELECT id, name FROM products WHERE name LIKE ?",
                                    (f"%{q}%",)).fetchall()
            else:
                rows = conn.execute(  # VULN: string-concatenated SQL
                    f"SELECT id, name FROM products WHERE name LIKE '%{q}%'").fetchall()  # noqa: S608
        except sqlite3.Error as exc:
            if hardened:
                return JSONResponse({"error": "bad request"}, status_code=400)
            return JSONResponse({"error": f"sqlite3.OperationalError: {exc}"}, status_code=500)
        return {"items": [{"id": r[0], "name": r[1]} for r in rows]}

    @app.get("/api/v2/greeting")
    def greeting(request: Request, name: str = "world"):
        if not principal(request):
            return deny()
        if hardened:
            return {"message": f"Hello {name}"}

        def evaluate(m: re.Match[str]) -> str:  # VULN: simulated template evaluation (a*b only)
            return str(int(m.group(1)) * int(m.group(2)))

        return {"message": "Hello " + re.sub(r"{{\s*(\d+)\s*\*\s*(\d+)\s*}}", evaluate, name)}

    @app.get("/api/v2/download")
    def download(request: Request, filename: str = "report.txt"):
        if not principal(request):
            return deny()
        if hardened:
            filename = re.sub(r"[\r\n]", "", filename)
            return Response(b"data", headers={"Content-Disposition": f'attachment; filename="{filename}"'})
        # VULN: header injection (simulated: CRLF in the value creates a new header)
        resp = Response(b"data")
        first, *rest = filename.split("\r\n")
        resp.headers["Content-Disposition"] = f'attachment; filename="{first}"'
        for line in rest:
            if ":" in line:
                k, v = line.split(":", 1)
                resp.headers[k.strip()] = v.strip()
        return resp

    @app.get("/api/v2/redirect")
    def redirect(next: str = "/api/v2/health"):
        if hardened and not next.startswith("/"):
            next = "/api/v2/health"
        return RedirectResponse(next, status_code=302)  # VULN: open redirect

    @app.post("/api/v2/orders")
    async def create_order(request: Request):
        if not principal(request):
            return deny()
        data = json.loads(await request.body())  # VULN: raises -> traceback in vulnerable mode
        return JSONResponse({"id": 9999, **data}, status_code=201)

    return app


LAB_OPENAPI: dict = {
    "openapi": "3.0.3",
    "info": {"title": "APIShield Lab API", "version": "2.0.0"},
    "servers": [{"url": "http://127.0.0.1"}],
    "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer",
                                                  "bearerFormat": "JWT"}}},
    "security": [{"bearer": []}],
    "paths": {
        "/api/v2/health": {"get": {"security": [], "responses": {"200": {"description": "ok"}}}},
        "/api/v2/me": {"get": {"responses": {"200": {"description": "current user"}}}},
        "/api/v2/users/{user_id}": {"get": {
            "parameters": [{"name": "user_id", "in": "path", "required": True,
                            "schema": {"type": "string", "example": "1"}}],
            "responses": {"200": {"description": "user"}}}},
        "/api/v2/orders": {
            "get": {"parameters": [{"name": "limit", "in": "query",
                                    "schema": {"type": "integer"}}],
                    "responses": {"200": {"description": "orders"}}},
            "post": {"requestBody": {"content": {"application/json": {"schema": {
                "type": "object", "properties": {"item": {"type": "string"}}}}}},
                "responses": {"201": {"description": "created"}}}},
        "/api/v2/admin/stats": {"get": {"tags": ["admin"],
                                        "responses": {"200": {"description": "stats"}}}},
        "/api/v2/products": {"get": {"parameters": [{"name": "q", "in": "query",
                                                     "schema": {"type": "string",
                                                                "example": "wid"}}],
                                     "responses": {"200": {"description": "products"}}}},
        "/api/v2/greeting": {"get": {"parameters": [{"name": "name", "in": "query",
                                                     "schema": {"type": "string"}}],
                                     "responses": {"200": {"description": "greeting"}}}},
        "/api/v2/download": {"get": {"parameters": [{"name": "filename", "in": "query",
                                                     "schema": {"type": "string"}}],
                                     "responses": {"200": {"description": "file"}}}},
        "/api/v2/redirect": {"get": {"security": [],
                                     "parameters": [{"name": "next", "in": "query",
                                                     "schema": {"type": "string"}}],
                                     "responses": {"302": {"description": "redirect"}}}},
    },
}
