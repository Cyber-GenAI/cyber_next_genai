#!/usr/bin/env python3
"""Import conf/apisix.yaml into the APISIX Admin API. Run from the project root."""
import json, os, sys, time, urllib.request, urllib.error
import yaml

key = next((l.split("=", 1)[1].strip().strip("\"'") for l in open(".env", encoding="utf-8")
            if l.startswith("APISIX_ADMIN_KEY=")), "")
if not key:
    sys.exit("APISIX_ADMIN_KEY is not set in .env")
base = "http://127.0.0.1:9180/apisix/admin"
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

def call(method, path, body=None):
    req = urllib.request.Request(base + path, method=method,
        data=None if body is None else json.dumps(body).encode(),
        headers={"X-API-KEY": key, "Content-Type": "application/json"})
    return opener.open(req, timeout=10).read()

for attempt in range(45):
    try:
        call("GET", "/routes"); break
    except urllib.error.HTTPError as e:
        if e.code in (401, 403): sys.exit(f"Admin API refused: {e.code}")
    except OSError:
        pass
    time.sleep(2)
else:
    sys.exit("Admin API did not answer. Check: docker logs apisix")

cfg = yaml.safe_load(open("deploy/gateway/apisix/conf/apisix.yaml", encoding="utf-8"))
failed = 0
for kind in ("upstreams", "plugin_configs", "routes"):
    for item in cfg.get(kind, []):
        body = dict(item); ident = body.pop("id")
        try:
            call("PUT", f"/{kind}/{ident}", body); print(f"ok    {kind}/{ident}")
        except urllib.error.HTTPError as e:
            failed += 1; print(f"FAIL  {kind}/{ident}: {e.code} {e.read().decode()[:300]}")
sys.exit(1 if failed else 0)