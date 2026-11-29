#!/usr/bin/env python3
"""Synthetic curl process. Never opens a network connection."""
import json
import os
from pathlib import Path
import sys

args = sys.argv[1:]
version = args == ["--disable", "--version"]
body = None if version or "--data-binary" not in args else sys.stdin.read()
log = os.environ.get("TEST_CURL_LOG")
if log:
    with Path(log).open("a", encoding="utf-8") as stream:
        stream.write(json.dumps({"kind": "version" if version else "request",
                                 "argv": args, "body": body}) + "\n")
if version:
    print("curl 8.0.0 (offline fixture)")
    print("Features: " + os.environ.get("TEST_CURL_FEATURES", "SSPI SPNEGO SSL"))
    sys.exit(int(os.environ.get("TEST_CURL_VERSION_EXIT", "0")))

response = json.loads(os.environ.get("TEST_CURL_RESPONSE", "{}"))
sys.stdout.write(response.get("body", '{"data":[{"value":1}]}'))
if not response.get("omit_status", False):
    sys.stdout.write("\n__NU_HTTP_AUTH_STATUS__:"
                     + response.get("http", "200") + ":" + response.get("connect", "000")
                     + response.get("ending", ""))
sys.stderr.write(response.get("stderr", ""))
sys.exit(response.get("exit", 0))
