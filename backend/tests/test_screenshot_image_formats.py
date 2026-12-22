"""Pillow opens only screenshot formats (defence against decoder advisories)."""

from PIL import Image

from app.services.eyewitness_service import EyeWitnessService
from app.services.playwright_screenshot import _image_dimensions


def _png(path):
    Image.new("RGB", (7, 3)).save(path, "PNG")
    return str(path)


def _signed_tiff(path):
    # Mode "I" with INT32_MIN: the input CVE-2026-137940 needs.
    img = Image.new("I", (2, 2))
    img.putpixel((0, 0), -2147483648)
    img.save(path, "TIFF")
    return str(path)


def test_png_screenshots_still_report_their_size(tmp_path):
    assert _image_dimensions(_png(tmp_path / "s.png")) == (7, 3)
    service = object.__new__(EyeWitnessService)
    assert service._get_image_dimensions(_png(tmp_path / "e.png")) == (7, 3)


def test_tiff_is_refused_even_with_a_screenshot_name(tmp_path):
    path = _signed_tiff(tmp_path / "shot.png")
    assert _image_dimensions(path) == (None, None)
    service = object.__new__(EyeWitnessService)
    assert service._get_image_dimensions(path) == (None, None)
