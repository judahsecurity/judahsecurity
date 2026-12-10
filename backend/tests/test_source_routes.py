"""Route mapping from source, per framework, without running the code."""

import json
import textwrap
from pathlib import Path

from app.services.agent import source_routes
from app.services.agent.source_routes import map_routes, route_for_location, route_url, routes_for_files


def _write(root: Path, files: dict[str, str]) -> Path:
    for name, body in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(body))
    return root


def _pairs(routes):
    return {(r.method, r.path) for r in routes}


def test_fastapi_prefixes_resolve_through_settings_and_include_router(tmp_path):
    _write(tmp_path, {
        "app/core/config.py": '''
            class Settings:
                API_PREFIX: str = "/api/v1"
            settings = Settings()
        ''',
        "app/routes/orders.py": '''
            from fastapi import APIRouter, Depends
            from app.deps import get_current_user, get_db
            router = APIRouter(prefix="/orders")

            @router.get("/{order_id}")
            def read_order(order_id: int, expand: bool = False, db=Depends(get_db),
                           user=Depends(get_current_user)):
                return {}

            @router.post("")
            async def create_order(payload: dict):
                return {}
        ''',
        "app/main.py": '''
            from fastapi import FastAPI
            from app.core.config import settings
            from app.routes import orders
            app = FastAPI()
            app.include_router(orders.router, prefix=settings.API_PREFIX)

            @app.get("/health")
            def health():
                return {}
        ''',
        "tests/test_orders.py": '''
            from fastapi import FastAPI
            from app.routes import orders
            app = FastAPI()
            app.include_router(orders.router, prefix="/fake")
        ''',
    })
    routes = map_routes(tmp_path)
    assert _pairs(routes) == {
        ("GET", "/api/v1/orders/{order_id}"), ("POST", "/api/v1/orders"), ("GET", "/health"),
    }
    read = next(r for r in routes if r.handler == "read_order")
    assert read.params == ["expand", "order_id"]
    assert read.auth_hints == ["get_current_user"]
    assert read.file == "app/routes/orders.py" and read.line == 6
    assert next(r for r in routes if r.handler == "create_order").auth_hints == []


def test_unresolvable_prefix_is_flagged_not_guessed(tmp_path):
    _write(tmp_path, {
        "main.py": '''
            import os
            from fastapi import FastAPI, APIRouter
            router = APIRouter()
            @router.get("/items")
            def items(): ...
            app = FastAPI()
            app.include_router(router, prefix=os.environ["PREFIX"])
        ''',
    })
    (route,) = map_routes(tmp_path)
    assert route.path == "/items" and route.prefix_unresolved


def test_flask_blueprints_and_converters(tmp_path):
    _write(tmp_path, {
        "shop/views.py": '''
            from flask import Blueprint
            from shop.auth import login_required
            bp = Blueprint("shop", __name__, url_prefix="/shop")

            @bp.route("/items/<int:item_id>", methods=["GET", "DELETE"])
            @login_required
            def item(item_id):
                ...
        ''',
        "shop/app.py": '''
            from flask import Flask
            from shop.views import bp
            app = Flask(__name__)
            app.register_blueprint(bp, url_prefix="/v2")
        ''',
    })
    routes = map_routes(tmp_path)
    assert _pairs(routes) == {("GET", "/v2/shop/items/{item_id}"), ("DELETE", "/v2/shop/items/{item_id}")}
    assert all(r.auth_hints == ["login_required"] for r in routes)


def test_django_includes(tmp_path):
    _write(tmp_path, {
        "site/urls.py": '''
            from django.urls import include, path
            urlpatterns = [path("api/", include("billing.urls")), path("admin/", admin_view)]
        ''',
        "billing/urls.py": '''
            from django.urls import path, re_path
            from . import views
            urlpatterns = [
                path("invoices/<int:pk>/", views.invoice_detail),
                re_path(r"^refunds/(?P<refund_id>[0-9]+)/$", views.refund),
            ]
        ''',
    })
    paths = {r.path for r in map_routes(tmp_path)}
    assert paths == {"/api/invoices/{pk}", "/api/refunds/{refund_id}", "/admin"}


def test_express_routers_mounted_with_use(tmp_path):
    _write(tmp_path, {
        "src/server.js": '''
            const express = require('express');
            const users = require('./routes/users');
            const app = express();
            app.use('/api', users);
            app.get('/healthz', (req, res) => res.send('ok'));
            axios.get('/not-a-route');
        ''',
        "src/routes/users.js": '''
            const router = express.Router();
            router.get('/users/:id', requireAuth, (req, res) => {});
            router.route('/users/:id/avatar').put(upload).delete(remove);
            module.exports = router;
        ''',
    })
    routes = map_routes(tmp_path)
    assert _pairs(routes) == {
        ("GET", "/api/users/{id}"), ("PUT", "/api/users/{id}/avatar"),
        ("DELETE", "/api/users/{id}/avatar"), ("GET", "/healthz"),
    }
    assert next(r for r in routes if r.method == "GET" and "users" in r.path).auth_hints == ["requireAuth"]


def test_nextjs_app_and_pages_routers(tmp_path):
    _write(tmp_path, {
        "app/api/orders/[id]/route.ts": '''
            export async function GET(req: Request) {}
            export async function DELETE(req: Request) {}
        ''',
        "app/(dashboard)/admin/page.tsx": "export default function Page() { return null }",
        "pages/api/legacy/[...slug].ts": '''
            export default function handler(req, res) {
              if (req.method === 'POST') {}
            }
        ''',
    })
    assert _pairs(map_routes(tmp_path)) == {
        ("GET", "/api/orders/{id}"), ("DELETE", "/api/orders/{id}"),
        ("GET", "/admin"), ("POST", "/api/legacy/{slug}"),
    }


def test_spring_class_and_method_mappings(tmp_path):
    _write(tmp_path, {
        "src/main/java/OrderController.java": '''
            @RestController
            @RequestMapping("/api/orders")
            public class OrderController {
                @GetMapping("/{id}")
                @PreAuthorize("hasRole('USER')")
                public Order get(@PathVariable Long id) { return null; }

                @PostMapping
                public Order create(@RequestBody Order order) { return null; }
            }
        ''',
    })
    routes = map_routes(tmp_path)
    assert _pairs(routes) == {("GET", "/api/orders/{id}"), ("POST", "/api/orders")}
    assert next(r for r in routes if r.method == "GET").auth_hints == ["PreAuthorize"]


def test_openapi_spec(tmp_path):
    (tmp_path / "openapi.json").write_text(json.dumps({
        "openapi": "3.0.0", "servers": [{"url": "https://api.example.com/v3"}],
        "paths": {"/pets/{petId}": {
            "parameters": [{"name": "petId", "in": "path"}],
            "get": {"operationId": "getPet", "parameters": [{"name": "fields", "in": "query"}]},
        }},
    }))
    (route,) = map_routes(tmp_path)
    assert (route.method, route.path, route.handler) == ("GET", "/v3/pets/{petId}", "getPet")
    assert route.params == ["fields", "petId"]


def test_symlinks_and_vendor_dirs_are_ignored(tmp_path):
    outside = tmp_path / "outside"
    _write(outside, {"evil.py": 'from fastapi import FastAPI\napp = FastAPI()\n@app.get("/x")\ndef x(): ...\n'})
    repo = tmp_path / "repo"
    _write(repo, {"node_modules/pkg/index.js": "const app = express(); app.get('/vendored', h);"})
    (repo / "link.py").symlink_to(outside / "evil.py")
    (repo / "linkdir").symlink_to(outside, target_is_directory=True)
    assert map_routes(repo) == []


def test_helpers_for_diffs_locations_and_urls(tmp_path):
    _write(tmp_path, {
        "api.py": '''
            from fastapi import FastAPI
            app = FastAPI()

            @app.get("/a/{a_id}")
            def a(a_id: int):
                x = 1
                return x

            @app.post("/b")
            def b():
                return 2
        ''',
    })
    routes = map_routes(tmp_path)
    assert {r.path for r in routes_for_files(routes, ["./api.py", "other.py"])} == {"/a/{a_id}", "/b"}
    assert route_for_location(routes, "api.py", 7).path == "/a/{a_id}"
    assert route_for_location(routes, "api.py", 12).path == "/b"
    assert route_for_location(routes, "api.py", 2) is None
    assert route_url("https://pr-1.preview.example.com/", routes[0]) == "https://pr-1.preview.example.com/a/1"


def test_large_files_are_skipped(tmp_path, monkeypatch):
    monkeypatch.setattr(source_routes, "MAX_FILE_BYTES", 50)
    _write(tmp_path, {"big.py": "from fastapi import FastAPI\napp = FastAPI()\n" + "#" * 100 + '\n@app.get("/x")\ndef x(): ...\n'})
    assert map_routes(tmp_path) == []
