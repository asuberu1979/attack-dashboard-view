#!/usr/bin/env python3
"""履歴スナップショットを比較して trends.json を作る。

- 前回スナップショット比: 総数の増減、発生国の急増・急減、新規出現国、ポート順位の変動
- DShield日次推移: 過去14日分（バックフィル済み）＋当日（途中経過）
"""
import json
from pathlib import Path

BASE = Path(__file__).resolve().parent


def load_json(path, default):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return default


def country_map(snap):
    rows = snap.get("country_all") or snap.get("arcs") or []
    return {r["cc"]: r for r in rows}


def main():
    hist_files = sorted((BASE / "history").glob("snapshot-*.json"))
    snaps = [load_json(f, {}) for f in hist_files]
    snaps = [s for s in snaps if s]
    current = load_json(BASE / "snapshot.json", {})
    if current and (not snaps or snaps[-1].get("generated_at_jst") != current.get("generated_at_jst")):
        snaps.append(current)

    trends = {"snapshot_count": len(snaps)}

    # --- 日次推移（DShield） ---
    daily = load_json(BASE / "data" / "dshield_daily_history.json", [])
    by_date = {r["date"]: r for r in daily}
    cur_daily = current.get("dshield_daily") or {}
    if cur_daily.get("date"):
        by_date[cur_daily["date"]] = cur_daily
    series = [by_date[d] for d in sorted(by_date)][-14:]
    trends["daily_series"] = series
    # 最後の「完了した日」とその前日の差
    full_days = [r for r in series if not (cur_daily.get("date") and r["date"] == cur_daily["date"])]
    if len(full_days) >= 2:
        last, prev = full_days[-1], full_days[-2]
        trends["last_full_day"] = {
            "date": last["date"],
            "records": last["records"],
            "records_delta_pct": round((last["records"] - prev["records"]) / prev["records"] * 100, 1) if prev["records"] else None,
            "sources": last["sources"],
            "sources_delta_pct": round((last["sources"] - prev["sources"]) / prev["sources"] * 100, 1) if prev["sources"] else None,
        }

    # --- 前回スナップショット比 ---
    if len(snaps) >= 2:
        prev_snap, last_snap = snaps[-2], snaps[-1]
        pm, lm = country_map(prev_snap), country_map(last_snap)
        movers = []
        for cc, row in lm.items():
            before = pm.get(cc, {}).get("total", 0)
            delta = row["total"] - before
            if delta != 0:
                movers.append({
                    "cc": cc, "name": row.get("name", cc), "delta": delta,
                    "now": row["total"], "before": before,
                    "pct": round(delta / before * 100, 1) if before else None,
                })
        gains = sorted([m for m in movers if m["delta"] > 0], key=lambda m: -m["delta"])[:5]
        drops = sorted([m for m in movers if m["delta"] < 0], key=lambda m: m["delta"])[:3]
        new_cc = [lm[cc] for cc in lm.keys() - pm.keys()]
        gone_cc = [pm[cc] for cc in pm.keys() - lm.keys()]

        prev_ports = {p["port"]: p for p in prev_snap.get("topports", [])}
        port_changes = []
        for p in last_snap.get("topports", []):
            before = prev_ports.get(p["port"])
            if before is None:
                port_changes.append({"port": p["port"], "service": p["service"], "kind": "new_rank_in", "rank": p["rank"]})
            elif before["rank"] != p["rank"]:
                port_changes.append({
                    "port": p["port"], "service": p["service"], "kind": "rank",
                    "from": before["rank"], "to": p["rank"],
                })
        for port, before in prev_ports.items():
            if port not in {p["port"] for p in last_snap.get("topports", [])}:
                port_changes.append({"port": port, "service": before["service"], "kind": "rank_out", "rank": before["rank"]})

        trends["prev_compare"] = {
            "prev_at": prev_snap.get("generated_at_jst"),
            "now_at": last_snap.get("generated_at_jst"),
            "total_delta": last_snap["totals"]["observed_ips_7d"] - prev_snap["totals"]["observed_ips_7d"],
            "gains": gains, "drops": drops,
            "new_countries": [{"cc": r["cc"], "name": r.get("name", r["cc"]), "total": r["total"]} for r in new_cc],
            "gone_countries": [{"cc": r["cc"], "name": r.get("name", r["cc"]), "total": r["total"]} for r in gone_cc],
            "port_changes": port_changes,
        }
    else:
        trends["prev_compare"] = None
        trends["baseline_at"] = snaps[-1].get("generated_at_jst") if snaps else None

    out = BASE / "trends.json"
    out.write_text(json.dumps(trends, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"wrote trends.json: snapshots={len(snaps)} daily_days={len(series)} prev_compare={'yes' if trends.get('prev_compare') else 'baseline'}")


if __name__ == "__main__":
    main()
