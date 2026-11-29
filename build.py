#!/usr/bin/env python3
"""dashboard_template.html + snapshot.json + trends.json -> index.html"""
import pathlib

BASE = pathlib.Path(__file__).resolve().parent
tpl = (BASE / "dashboard_template.html").read_text(encoding="utf-8")
snap = (BASE / "snapshot.json").read_text(encoding="utf-8")
trends_path = BASE / "trends.json"
trends = trends_path.read_text(encoding="utf-8") if trends_path.exists() else "{}"
assert "__SNAPSHOT_JSON__" in tpl and "__TRENDS_JSON__" in tpl
out = tpl.replace("__SNAPSHOT_JSON__", snap).replace("__TRENDS_JSON__", trends)
(BASE / "index.html").write_text(out, encoding="utf-8")
print("built index.html")
