"""A small JEPA-style world model over canonical HTTP exchanges (numpy only).

Each recorded exchange is reduced to a secret-free canonical form (see
``canonical`` in app/services/agent/jepa.py): the request's *action* (method,
a hash of the route template, parameter count, probe kind, identity kind) and
its *outcome* (status bucket, length bucket, latency bucket, content family).
No URL, header value, cookie, token or body text ever reaches this module.

The model works in a latent space, as a JEPA does:

* a fixed encoder ``E`` maps a whole exchange (action + outcome) to a latent
  vector (random projection + tanh; fixed weights stand in for the EMA target
  encoder, which a model this small does not need);
* a learned predictor maps (E(previous exchange on the route), next action) to
  the predicted latent of the next exchange (ridge regression);
* two logistic heads on the same input estimate P(refused) and P(no change).

``surprise`` is the squared prediction error in latent space divided by the
mean training error: about 1 for an ordinary answer, well above 1 for an
answer the model did not expect. An untrained model answers neutral values
and ``untrained: true``; the caller acts on nothing.

ARTEX ships the same idea as a PyTorch sidecar (github.com/BaaRai/ARTEX,
jepa/, jepa_service/, docs/jepa.md); this is an independent, smaller
implementation.
"""

from __future__ import annotations

import hashlib
import json
import math
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

import numpy as np

VERSION = 1
ACTION_DIM = 64
OUTCOME_DIM = 32
LATENT_DIM = 32
SEED = 20261222

METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
STATUSES = (200, 201, 204, 301, 302, 304, 400, 401, 403, 404, 405, 409, 422, 429,
            500, 502, 503)
CONTENT = ("html", "json", "xml", "text", "other", "none")
REFUSED = frozenset({401, 403, 406, 429})


def _slot(token: str, dim: int) -> int:
    return int(hashlib.sha256(token.encode()).hexdigest()[:8], 16) % dim


def action_vector(features: Mapping[str, Any]) -> np.ndarray:
    v = np.zeros(ACTION_DIM)
    method = str(features.get("method") or "OTHER").upper()
    v[_slot("m:" + (method if method in METHODS else "OTHER"), ACTION_DIM)] += 1.0
    v[_slot("r:" + str(features.get("route") or ""), ACTION_DIM)] += 1.0
    v[_slot("p:" + str(features.get("probe") or "none"), ACTION_DIM)] += 1.0
    v[_slot("i:" + str(features.get("identity") or "anonymous"), ACTION_DIM)] += 1.0
    params = int(features.get("params") or 0)
    v[_slot("n:" + str(min(params, 8)), ACTION_DIM)] += 0.5
    if features.get("body"):
        v[_slot("body", ACTION_DIM)] += 0.5
    return v


def outcome_vector(features: Mapping[str, Any]) -> np.ndarray:
    v = np.zeros(OUTCOME_DIM)
    try:
        status = int(features.get("status") or 0)
    except (TypeError, ValueError):
        status = 0
    v[_slot("s:" + (str(status) if status in STATUSES else f"{status // 100}xx"), OUTCOME_DIM)] += 1.0
    v[_slot("c:" + str(features.get("content") or "none"), OUTCOME_DIM)] += 0.5
    v[_slot("l:" + str(int(features.get("length_bucket") or 0)), OUTCOME_DIM)] += 0.5
    v[_slot("t:" + str(int(features.get("latency_bucket") or 0)), OUTCOME_DIM)] += 0.5
    return v


def refused(features: Mapping[str, Any]) -> bool:
    try:
        return int(features.get("status") or 0) in REFUSED
    except (TypeError, ValueError):
        return False


def unchanged(context: Mapping[str, Any], target: Mapping[str, Any]) -> bool:
    """Same status and length bucket as the previous exchange on the route."""
    return (context.get("status") == target.get("status")
            and context.get("length_bucket") == target.get("length_bucket"))


class Encoder:
    """Fixed random projection of a whole exchange into the latent space."""

    def __init__(self) -> None:
        rng = np.random.default_rng(SEED)
        self.w = rng.normal(0, 1 / math.sqrt(ACTION_DIM + OUTCOME_DIM),
                            (ACTION_DIM + OUTCOME_DIM, LATENT_DIM))

    def __call__(self, features: Mapping[str, Any]) -> np.ndarray:
        x = np.concatenate([action_vector(features), outcome_vector(features)])
        return np.tanh(x @ self.w)


def _inputs(encoder: Encoder, context: Mapping[str, Any], target: Mapping[str, Any]) -> np.ndarray:
    return np.concatenate([encoder(context), action_vector(target), [1.0]])


def _sigmoid(x: np.ndarray) -> np.ndarray:
    return 1.0 / (1.0 + np.exp(-np.clip(x, -30, 30)))


def _logistic(x: np.ndarray, y: np.ndarray, steps: int = 400, lr: float = 0.5,
              l2: float = 1e-3) -> np.ndarray:
    w = np.zeros(x.shape[1])
    for _ in range(steps):
        p = _sigmoid(x @ w)
        grad = x.T @ (p - y) / len(y) + l2 * w
        w -= lr * grad
    return w


class WorldModel:
    def __init__(self) -> None:
        self.encoder = Encoder()
        self.predictor: Optional[np.ndarray] = None
        self.head_refused: Optional[np.ndarray] = None
        self.head_unchanged: Optional[np.ndarray] = None
        self.residual = 1.0
        self.samples = 0

    @property
    def trained(self) -> bool:
        return self.predictor is not None

    # -- training ------------------------------------------------------------
    def fit(self, pairs: Sequence[Tuple[Mapping[str, Any], Mapping[str, Any]]],
            ridge: float = 1e-2) -> Dict[str, float]:
        if len(pairs) < 8:
            raise ValueError("need at least 8 (context, target) pairs to train")
        x = np.stack([_inputs(self.encoder, c, t) for c, t in pairs])
        z = np.stack([self.encoder(t) for _c, t in pairs])
        reg = ridge * np.eye(x.shape[1])
        reg[-1, -1] = 0.0  # do not shrink the bias
        self.predictor = np.linalg.solve(x.T @ x + reg, x.T @ z)
        err = ((x @ self.predictor - z) ** 2).sum(axis=1)
        self.residual = float(max(err.mean(), 1e-6))
        y_ref = np.array([1.0 if refused(t) else 0.0 for _c, t in pairs])
        y_unc = np.array([1.0 if unchanged(c, t) else 0.0 for c, t in pairs])
        self.head_refused = _logistic(x, y_ref)
        self.head_unchanged = _logistic(x, y_unc)
        self.samples = len(pairs)
        return {"samples": float(self.samples), "residual": self.residual,
                "refused_rate": float(y_ref.mean()), "unchanged_rate": float(y_unc.mean())}

    # -- scoring ---------------------------------------------------------------
    def predict(self, context: Mapping[str, Any], action: Mapping[str, Any]) -> Dict[str, float]:
        """Before a call runs: P(refused), P(no change) for this action."""
        if not self.trained:
            return {"p_refused": 0.0, "p_no_change": 0.0}
        x = _inputs(self.encoder, context, action)
        return {"p_refused": float(_sigmoid(x @ self.head_refused)),
                "p_no_change": float(_sigmoid(x @ self.head_unchanged))}

    def score(self, context: Mapping[str, Any], target: Mapping[str, Any]) -> Dict[str, Any]:
        """After a call: how surprising the answer was, plus the prediction."""
        if not self.trained:
            return {"surprise": 0.0, "p_refused": 0.0, "p_no_change": 0.0, "untrained": True}
        x = _inputs(self.encoder, context, target)
        err = float(((x @ self.predictor - self.encoder(target)) ** 2).sum())
        return {"surprise": round(err / self.residual, 4),
                "p_refused": round(float(_sigmoid(x @ self.head_refused)), 4),
                "p_no_change": round(float(_sigmoid(x @ self.head_unchanged)), 4),
                "untrained": False}

    # -- checkpoint ------------------------------------------------------------
    def save(self, path: str) -> None:
        if not self.trained:
            raise ValueError("cannot save an untrained model")
        meta = json.dumps({"version": VERSION, "samples": self.samples,
                           "residual": self.residual})
        np.savez(path, predictor=self.predictor, head_refused=self.head_refused,
                 head_unchanged=self.head_unchanged, meta=np.array(meta))

    @classmethod
    def load(cls, path: str) -> "WorldModel":
        model = cls()
        with np.load(path, allow_pickle=False) as data:
            meta = json.loads(str(data["meta"]))
            if int(meta.get("version", 0)) != VERSION:
                raise ValueError(f"checkpoint version {meta.get('version')} != {VERSION}")
            model.predictor = data["predictor"]
            model.head_refused = data["head_refused"]
            model.head_unchanged = data["head_unchanged"]
        model.residual = float(meta.get("residual") or 1.0)
        model.samples = int(meta.get("samples") or 0)
        return model


def read_pairs(lines: Iterable[str]) -> List[Tuple[Dict[str, Any], Dict[str, Any]]]:
    """(context, target) pairs from archive JSONL lines; bad lines are skipped."""
    pairs = []
    for line in lines:
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row, dict) and isinstance(row.get("context"), dict) \
                and isinstance(row.get("target"), dict):
            pairs.append((row["context"], row["target"]))
    return pairs


__all__ = ["WorldModel", "read_pairs", "refused", "unchanged", "VERSION"]
