"""Train the Prowl world model from the recorded archive.

    python train.py --archive /data/archive --out /data/jepa/model.npz

Reads every ``*.jsonl`` file under --archive (one line per (context, target)
pair, written by the backend when AGENT_JEPA_RECORD is on), holds out
--holdout of the pairs, fits the model on the rest and prints calibration on
the held-out pairs: Brier score of P(refused) and P(no change) against the
base-rate predictor, and the mean surprise. The checkpoint is written
atomically, so a running scorer picks it up on its next request.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import random
import sys

from model import WorldModel, read_pairs, refused, unchanged


def _brier(pairs, model):
    if not pairs:
        return {}
    ref = unc = ref_base = unc_base = surprise = 0.0
    y_ref = [1.0 if refused(t) else 0.0 for _c, t in pairs]
    y_unc = [1.0 if unchanged(c, t) else 0.0 for c, t in pairs]
    base_ref = sum(y_ref) / len(y_ref)
    base_unc = sum(y_unc) / len(y_unc)
    for (c, t), yr, yu in zip(pairs, y_ref, y_unc):
        s = model.score(c, t)
        ref += (s["p_refused"] - yr) ** 2
        unc += (s["p_no_change"] - yu) ** 2
        ref_base += (base_ref - yr) ** 2
        unc_base += (base_unc - yu) ** 2
        surprise += s["surprise"]
    n = len(pairs)
    return {"holdout": n, "brier_refused": round(ref / n, 4),
            "brier_refused_baseline": round(ref_base / n, 4),
            "brier_no_change": round(unc / n, 4),
            "brier_no_change_baseline": round(unc_base / n, 4),
            "mean_surprise": round(surprise / n, 3)}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--archive", default=os.environ.get("JEPA_ARCHIVE_DIR", "/data/archive"))
    parser.add_argument("--out", default=os.environ.get("JEPA_MODEL_PATH", "/data/jepa/model.npz"))
    parser.add_argument("--holdout", type=float, default=0.2)
    parser.add_argument("--seed", type=int, default=7)
    args = parser.parse_args(argv)

    pairs = []
    for path in sorted(glob.glob(os.path.join(args.archive, "**", "*.jsonl"), recursive=True)):
        with open(path, encoding="utf-8") as handle:
            pairs.extend(read_pairs(handle))
    if len(pairs) < 10:
        print(json.dumps({"error": "not enough recorded pairs", "pairs": len(pairs)}))
        return 1
    random.Random(args.seed).shuffle(pairs)
    cut = max(1, int(len(pairs) * args.holdout))
    held, train = pairs[:cut], pairs[cut:]
    model = WorldModel()
    stats = model.fit(train)
    report = {"trained_on": len(train), **stats, **_brier(held, model)}
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    tmp = args.out + ".tmp.npz"
    model.save(tmp)
    os.replace(tmp, args.out)
    report["checkpoint"] = args.out
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
