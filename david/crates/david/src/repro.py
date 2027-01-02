#!/usr/bin/env python3
"""Sends the recorded requests of one finding again and says whether it still
happens. Exit code: 0 it does, 1 it does not, 2 that cannot be told."""
import argparse
import base64
import json
import os
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

PROOF = json.loads(base64.b64decode("@DATA@"))
REMOVED = "[removed]"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def send(step, args):
    url = step["url"]
    if step["url_secret"]:
        secret = urllib.parse.quote(os.environ[step["url_secret"]], safe="")
        url = url.replace("%5Bremoved%5D", secret).replace(REMOVED, secret)
    if args.base_url:
        there, here = urllib.parse.urlsplit(args.base_url), urllib.parse.urlsplit(url)
        url = urllib.parse.urlunsplit((there.scheme, there.netloc, here.path, here.query, ""))
    body = base64.b64decode(step["body_base64"]) if step["body_base64"] is not None else None
    if step["body_secret"]:
        body = body.replace(REMOVED.encode(), os.environ[step["body_secret"]].encode())
    request = urllib.request.Request(url, data=body, method=step["method"])
    for name, value in step["headers"]:
        if isinstance(value, dict):
            value = os.environ[value["env"]]
        request.add_header(name, value)
    context = ssl.create_default_context()
    if args.insecure:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    opener = urllib.request.build_opener(
        NoRedirect, urllib.request.HTTPSHandler(context=context)
    )
    try:
        answer = opener.open(request, timeout=args.timeout)
    except urllib.error.HTTPError as error:
        answer = error
    with answer:
        text = answer.read(8 * 1024 * 1024).decode("utf-8", "replace")
        lines = ["HTTP/1.1 %d %s" % (answer.status, answer.reason)]
        lines += ["%s: %s" % (k.lower(), v) for k, v in answer.headers.items()]
        head = "\n".join(lines)
        return answer.status, head, text


def judge(results):
    """The same rule as David's own check of a finding."""
    for step, answer in results:
        if answer is None:
            return 2, "a request got no answer"
        if answer[0] in (429, 502, 503, 504) and answer[0] != step["status"]:
            return 2, "the target refused or was not available (%d)" % answer[0]
    (control, normal), proofs = results[0], results[1:]

    def shows(answer, step):
        return all(q in answer[1] or q in answer[2] for q in step["quotes"])

    if any(shows(normal, step) for step, _ in proofs):
        return 2, "the control shows it too, so it says nothing"
    if normal[0] != control["status"]:
        return 2, "the control was answered %d, and %d before" % (normal[0], control["status"])
    shown = [step for step, answer in proofs if shows(answer, step)]
    gone = [step for step, answer in proofs if not shows(answer, step)]
    if not gone:
        return 0, "it still happens"
    if len({s["account"] for s in shown}) >= (2 if PROOF["two_accounts"] else 1):
        return 2, "only a part of it still happens"
    for step in gone:
        # An expired session or a block looks like a fix.
        works = any(s["account"] == step["account"] for s in shown) or (
            control["account"] == step["account"] and normal[0] not in (401, 403, 407)
        )
        if not works:
            return 2, "%s no longer shows it, but nothing else sent as %s got a normal answer" % (
                step["id"], step["account"] or "nobody")
    return 1, "it does not happen any more"


def main():
    parser = argparse.ArgumentParser(description="%(finding)s: %(title)s" % {
        k: str(PROOF[k]).replace("%", "%%") for k in ("finding", "title")})
    parser.add_argument("--base-url", help="check another copy, such as https://staging.example.com")
    parser.add_argument("--timeout", type=float, default=20)
    parser.add_argument("--insecure", action="store_true", help="accept any TLS certificate")
    parser.add_argument("--allow-writes", action="store_true", help="send requests that change data")
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    args = parser.parse_args()

    results = []
    missing = [n for n in PROOF["needs"] if not os.environ.get(n["name"])]
    if missing:
        code, why = 2, "set " + "; ".join("%(name)s (%(what)s)" % n for n in missing)
    elif any(s["changes_data"] for s in PROOF["steps"]) and not args.allow_writes:
        code, why = 2, "it changes data: add --allow-writes if that is all right"
    else:
        for step in PROOF["steps"]:
            try:
                results.append((step, send(step, args)))
            except (OSError, ValueError) as error:
                print("%s: %s" % (step["id"], error), file=sys.stderr)
                results.append((step, None))
        code, why = judge(results)
    verdict = ("reproduced", "not_reproduced", "inconclusive")[code]
    sent = [{"id": s["id"], "role": s["role"], "status": a and a[0]} for s, a in results]
    if args.json:
        print(json.dumps({"finding": PROOF["finding"], "verdict": verdict, "why": why, "sent": sent}))
    else:
        for s in sent:
            print("%(id)s %(role)s: %(status)s" % s)
        print("%s: %s" % (verdict, why))
    sys.exit(code)


if __name__ == "__main__":
    main()
