"""Who sees the ``android_device`` playbook by default (E93, q3).

The pack (``skill_packs/android_device/SKILL.md``) is always loadable with
``load_skill('android_device')``. It is *pushed* only when a device can be
used in this deployment: ``AGENT_ADB_ACCESS`` on with the isolated sandbox
(``adb_access.enabled()``) and ``AGENT_ANDROID_DEVICE_PLAYBOOK`` on (default).
Then

* the mobile specialists (``mobile_device``, ``mobile_static``, the lanes
  Android cells name) get the full pack in their skill prompt;
* the main agent (the pentest lead) gets a short digest and the pointer to
  the full pack in its tool documentation.

With device access off nothing is pushed: the pack's first section says what
an operator must approve, and the static ingest note already tells the agent
that device cells wait for a device.
"""

from __future__ import annotations

PACK = "android_device"
SPECIALISTS = ("mobile_device", "mobile_static", "mobile", "android")

LEAD_DIGEST = """
### Android device playbook (ADB access is on)
- Device cells (vector=device, requires_device) are settled with the adb tool, one gated command per call. load_skill('android_device') holds the full procedure.
- First confirm the device runs the analysed build (pm path / dumpsys package / sha256sum vs the surface's apk.sha256).
- Per class: exported components (am start / start-service / broadcast), deep links (am start -a VIEW -d), providers (content query / read, read-only), storage (run-as on debuggable builds, external storage), backup rules, WebView (devtools socket, bridges), logcat (--pid, read-only).
- Evidence: serial, build check, exact command and the deciding output lines; secrets by kind and fingerprint only. Pinning and root detection are observed, never bypassed without operator approval.
- Cleanup before the run ends: force-stop the app, remove pushed files, uninstall helper apps, undo settings changes.
"""


def visible() -> bool:
    """Whether the playbook is pushed by default for this deployment."""
    try:
        from app.core.config import settings
        from app.services.agent import adb_access

        return bool(getattr(settings, "AGENT_ANDROID_DEVICE_PLAYBOOK", True)) and adb_access.enabled()
    except Exception:
        return False


def lead_block() -> str:
    """Digest for the main agent's tool documentation, or ''."""
    return LEAD_DIGEST if visible() else ""


def specialist_packs(specialist: str) -> tuple:
    """Extra SKILL.md pack names for ``specialist`` (empty unless visible)."""
    return (PACK,) if specialist in SPECIALISTS and visible() else ()


__all__ = ["LEAD_DIGEST", "PACK", "SPECIALISTS", "lead_block", "specialist_packs", "visible"]
