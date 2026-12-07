"""Screenshot engines: gowitness output parsing, fallback, and storage rules.

The gowitness tests drive a stand-in executable that mimics `gowitness scan
file` (writes PNGs plus JSON lines, and nothing for unreachable targets), so
they run without Chrome. A final test runs the real binary when installed.
"""

import asyncio
import base64
import os
import shutil
import stat
import sys
import textwrap
import threading
from http.server import HTTPServer, SimpleHTTPRequestHandler

import pytest

from app.services import gowitness_service, screenshot_service
from app.services.screenshot_storage import (
    ScreenshotResult,
    change_percentage,
    is_changed,
    media_type_for,
    resolve_stored_path,
)

# 1x1 PNG
PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg=="
)


@pytest.fixture
def shots_root(tmp_path, monkeypatch):
    root = tmp_path / "screenshots"
    monkeypatch.setenv("SCREENSHOTS_DIR", str(root))
    return root


def _fake_gowitness(tmp_path, *, exit_code=0, emit=True):
    """Executable that behaves like `gowitness scan file` for URLs containing 'ok'."""
    script = tmp_path / "fake-gowitness"
    script.write_text(textwrap.dedent(f"""\
        #!{sys.executable}
        import base64, json, os, sys
        args = sys.argv[1:]
        if args[:1] == ["version"]:
            print("gowitness: 3.2.2"); sys.exit(0)
        val = lambda flag: args[args.index(flag) + 1]
        urls = [u.strip() for u in open(val("-f")) if u.strip()]
        shots = val("--screenshot-path")
        assert val("--screenshot-format") == "png"
        os.makedirs(shots, exist_ok=True)
        png = base64.b64decode({base64.b64encode(PNG).decode()!r})
        with open(val("--write-jsonl-file"), "w") as out:
            for i, url in enumerate(urls):
                if {emit!r} and "ok" in url:
                    name = "shot%d.png" % i
                    open(os.path.join(shots, name), "wb").write(png)
                    out.write(json.dumps({{
                        "url": url, "final_url": url + "/home", "response_code": 200,
                        "title": "Login", "file_name": name, "failed": False,
                        "perception_hash": "p:ffff0000ffff0000",
                        "html": "<form><input type=password></form>",
                        "headers": [{{"key": "Server", "value": "nginx"}},
                                    {{"key": "Content-Type", "value": "text/html"}}],
                        "technologies": [{{"value": "Nginx"}}],
                    }}) + "\\n")
        sys.exit({exit_code})
        """))
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return str(script)


def _use_fake(monkeypatch, path, tmp_path):
    chrome = tmp_path / "chrome"
    chrome.write_text("#!/bin/sh\n")
    chrome.chmod(0o755)
    monkeypatch.setenv("GOWITNESS_PATH", path)
    monkeypatch.setenv("GOWITNESS_CHROME_PATH", str(chrome))


def test_gowitness_results_map_back_to_inputs(tmp_path, shots_root, monkeypatch):
    _use_fake(monkeypatch, _fake_gowitness(tmp_path), tmp_path)
    results = asyncio.run(gowitness_service.capture_screenshots_gowitness(
        ["ok.example.com", "https://down.example.com", "ok.example.com"], 7,
    ))

    assert [r.url for r in results] == ["https://ok.example.com", "https://down.example.com"]
    ok, down = results
    assert ok.success and ok.engine == "gowitness"
    assert ok.http_status == 200 and ok.page_title == "Login"
    assert ok.server_header == "nginx"
    assert ok.response_headers["Content-Type"] == "text/html"
    assert ok.technologies == ["Nginx"]
    assert ok.image_hash == "p:ffff0000ffff0000"
    assert (ok.width, ok.height) == (1, 1)

    # Paths are stored relative to the root and resolve to readable files.
    assert not os.path.isabs(ok.file_path) and ok.file_path.startswith("7/")
    image = resolve_stored_path(ok.file_path)
    assert os.path.isfile(image) and media_type_for(image) == "image/png"
    assert stat.S_IMODE(os.stat(image).st_mode) == 0o644
    html = resolve_stored_path(ok.source_path)
    assert "password" in open(html).read()

    assert not down.success and down.error_message


def test_gowitness_unavailable_when_binary_missing(tmp_path, shots_root, monkeypatch):
    monkeypatch.setenv("GOWITNESS_PATH", str(tmp_path / "missing"))
    monkeypatch.setenv("PATH", str(tmp_path))
    with pytest.raises(gowitness_service.GowitnessUnavailable):
        asyncio.run(gowitness_service.capture_screenshots_gowitness(["https://a.test"], 1))


def test_gowitness_crash_with_no_output_is_unavailable(tmp_path, shots_root, monkeypatch):
    _use_fake(monkeypatch, _fake_gowitness(tmp_path, exit_code=3, emit=False), tmp_path)
    with pytest.raises(gowitness_service.GowitnessUnavailable):
        asyncio.run(gowitness_service.capture_screenshots_gowitness(["https://ok.test"], 1))


def test_capture_urls_falls_back_to_playwright(monkeypatch):
    async def gowitness_down(*_a, **_k):
        raise gowitness_service.GowitnessUnavailable("no chrome")

    async def playwright(urls, org, **_k):
        return [ScreenshotResult(url=u, success=True, engine="playwright") for u in urls]

    monkeypatch.setattr(gowitness_service, "capture_screenshots_gowitness", gowitness_down)
    import app.services.playwright_screenshot as pw
    monkeypatch.setattr(pw, "capture_screenshots_playwright", playwright)
    monkeypatch.setattr(pw, "_check_playwright_available", lambda: True)
    monkeypatch.setattr(screenshot_service, "ENGINE_ORDER", ["gowitness", "playwright"])

    results = asyncio.run(screenshot_service.capture_urls(["a.test", "https://a.test"], 1))
    assert [(r.url, r.engine) for r in results] == [("https://a.test", "playwright")]


def test_capture_urls_reports_when_no_engine(monkeypatch):
    monkeypatch.setattr(screenshot_service, "ENGINE_ORDER", [])
    with pytest.raises(screenshot_service.ScreenshotEngineUnavailable):
        asyncio.run(screenshot_service.capture_urls(["a.test"], 1))


def test_stored_paths_cannot_escape_root(shots_root):
    assert resolve_stored_path("../../etc/passwd") is None
    assert resolve_stored_path("/etc/passwd") is None
    assert resolve_stored_path("1/run/x.png") == os.path.join(os.path.realpath(shots_root), "1/run/x.png")
    assert resolve_stored_path(None) is None


def test_media_type_follows_file_bytes(tmp_path):
    jpeg = tmp_path / "shot.png"  # wrong extension on purpose
    jpeg.write_bytes(b"\xff\xd8\xff\xe0" + b"\0" * 16)
    assert media_type_for(str(jpeg)) == "image/jpeg"


def test_perceptual_change_detection_ignores_small_differences():
    assert change_percentage("p:ffffffffffffffff", "p:ffffffffffffffff") == 0
    small, pct = is_changed("p:ffffffffffffffff", "p:fffffffffffffffe")
    assert not small and pct == 2
    big, pct = is_changed("p:ffffffffffffffff", "p:0000000000000000")
    assert big and pct == 100
    assert change_percentage("a" * 64, "b" * 64) == 100
    assert is_changed(None, "p:00") == (False, None)


def test_screenshot_evidence_reads_relative_source_path(shots_root):
    from types import SimpleNamespace
    from app.services.sitemap_evidence_service import capture_from_screenshot

    page = shots_root / "3" / "run" / "page_source.html"
    page.parent.mkdir(parents=True)
    page.write_text("<html>hi</html>")
    shot = SimpleNamespace(source_path="3/run/page_source.html", url="https://a.test",
                           response_headers={}, http_status=200, captured_at=None)
    capture = capture_from_screenshot(shot)
    assert capture["requests"][0]["response"]["body"] == "<html>hi</html>"


@pytest.mark.skipif(not shutil.which("gowitness") and not os.environ.get("GOWITNESS_PATH"),
                    reason="gowitness not installed")
def test_real_gowitness_captures_local_page(tmp_path, shots_root):
    if not gowitness_service.find_chrome():
        pytest.skip("no Chromium available")
    site = tmp_path / "site"
    site.mkdir()
    (site / "index.html").write_text("<html><head><title>Real GW</title></head><body>hi</body></html>")
    handler = lambda *a, **k: SimpleHTTPRequestHandler(*a, directory=str(site), **k)  # noqa: E731
    server = HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{server.server_port}/"
        results = asyncio.run(gowitness_service.capture_screenshots_gowitness(
            [url, "http://127.0.0.1:1/"], 1,
            gowitness_service.GowitnessConfig(timeout=15, delay=1, threads=2),
        ))
    finally:
        server.shutdown()
    by_url = {r.url: r for r in results}
    assert by_url[url].success and by_url[url].page_title == "Real GW"
    assert by_url[url].image_hash.startswith("p:")
    assert media_type_for(resolve_stored_path(by_url[url].file_path)) == "image/png"
    assert not by_url["http://127.0.0.1:1/"].success


def test_image_endpoint_serves_stored_capture_inline(shots_root, tmp_path):
    """A stored gowitness/Playwright capture is served with its real content type."""
    from types import SimpleNamespace

    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    from app.api.deps import get_current_user_optional, get_db
    from app.api.routes import screenshots as routes
    from app.models.asset import Asset
    from app.models.screenshot import Screenshot, ScreenshotStatus

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Asset.__table__.create(engine)
    Screenshot.__table__.create(engine)
    db = sessionmaker(bind=engine)()

    shot_dir = shots_root / "1" / "run"
    shot_dir.mkdir(parents=True)
    (shot_dir / "a.png").write_bytes(PNG)
    (shot_dir / "b.jpeg").write_bytes(b"\xff\xd8\xff\xe0" + b"\0" * 32)
    db.add_all([
        Screenshot(id=1, asset_id=99, url="https://a.test", status=ScreenshotStatus.SUCCESS, file_path="1/run/a.png"),
        Screenshot(id=2, asset_id=99, url="https://b.test", status=ScreenshotStatus.SUCCESS, file_path="1/run/b.jpeg"),
        Screenshot(id=3, asset_id=99, url="https://c.test", status=ScreenshotStatus.SUCCESS, file_path="../../etc/passwd"),
    ])
    db.commit()

    app = FastAPI()
    app.include_router(routes.router)
    app.dependency_overrides[get_db] = lambda: db
    app.dependency_overrides[get_current_user_optional] = lambda: SimpleNamespace(
        role=SimpleNamespace(value="admin"), organization_id=1)
    client = TestClient(app)

    png = client.get("/screenshots/image/1")
    assert png.status_code == 200 and png.content == PNG
    assert png.headers["content-type"] == "image/png"
    assert png.headers["content-disposition"].startswith("inline")
    assert client.get("/screenshots/image/2").headers["content-type"] == "image/jpeg"
    assert client.get("/screenshots/image/3").status_code == 404
