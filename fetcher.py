#!/usr/bin/env python3
"""攻撃観測ダッシュボード簡易版 v0 — 取得・集約スクリプト

公開フィードを取得し、国単位に集約した snapshot.json を作る。
生IPアドレスは出力しない（最新観測リストも末尾オクテットを伏せる）。
DataPlane.org のデータは非商用のみ可・再配布禁止のため、集約結果のみを扱う。

使い方:
  python3 fetcher.py            # data/ の取得済みファイルから snapshot.json を生成
  python3 fetcher.py --fetch    # フィードとIP→国DBも再取得してから生成

データ源:
  - DataPlane.org sshpwauth.txt / telnetlogin.txt (直近7日, 非商用のみ)
  - SANS ISC / DShield API topports / dailysummary (帰属表示が必要)
  - IP→国照合: DB-IP Lite (CC BY 4.0, https://db-ip.com/) via sapics/ip-location-db
"""
import bisect
import csv
import ipaddress
import json
import re
import sys
import time
import urllib.request
from collections import Counter, defaultdict
from urllib.parse import unquote
from datetime import datetime, timedelta, timezone
from pathlib import Path

BASE = Path(__file__).resolve().parent
DATA = BASE / "data"
CACHE = BASE / "cache"
UA = "MosyasouAttackDashboardPrototype/0.1 (personal research; contact via owner)"
JST = timezone(timedelta(hours=9))

FEEDS = {
    "sshpwauth.txt": "https://dataplane.org/sshpwauth.txt",
    "telnetlogin.txt": "https://dataplane.org/telnetlogin.txt",
    "dshield_topports.json": "https://isc.sans.edu/api/topports/records/10?json",
    "dshield_dailysummary.json": "https://isc.sans.edu/api/dailysummary?json",
}
IP2COUNTRY_URL = "https://cdn.jsdelivr.net/npm/@ip-location-db/dbip-country/dbip-country-ipv4.csv"
IP2COUNTRY_FILE = CACHE / "dbip-country-ipv4.csv"

# 国コード -> (緯度, 経度, 日本語名) 代表点は国の重心付近。表示専用。
CENTROIDS = {
    "CN": (35.0, 105.0, "中国"), "US": (39.8, -98.6, "アメリカ"), "RU": (60.0, 90.0, "ロシア"),
    "IN": (21.1, 78.4, "インド"), "BR": (-10.8, -52.9, "ブラジル"), "VN": (14.1, 108.3, "ベトナム"),
    "KR": (36.5, 127.9, "韓国"), "TW": (23.7, 121.0, "台湾"), "HK": (22.3, 114.2, "香港"),
    "SG": (1.35, 103.8, "シンガポール"), "NL": (52.1, 5.3, "オランダ"), "DE": (51.1, 10.4, "ドイツ"),
    "FR": (46.6, 2.5, "フランス"), "GB": (54.0, -2.5, "イギリス"), "JP": (36.2, 138.25, "日本"),
    "ID": (-2.5, 118.0, "インドネシア"), "TH": (15.9, 101.0, "タイ"), "BD": (23.7, 90.4, "バングラデシュ"),
    "PK": (30.4, 69.3, "パキスタン"), "NG": (9.1, 8.7, "ナイジェリア"), "ZA": (-29.0, 25.0, "南アフリカ"),
    "EG": (26.8, 30.8, "エジプト"), "TR": (39.0, 35.2, "トルコ"), "IR": (32.4, 53.7, "イラン"),
    "IQ": (33.2, 43.7, "イラク"), "PL": (51.9, 19.1, "ポーランド"), "UA": (48.4, 31.2, "ウクライナ"),
    "RO": (45.9, 25.0, "ルーマニア"), "BG": (42.7, 25.5, "ブルガリア"), "LT": (56.0, 23.9, "リトアニア"),
    "ES": (40.2, -3.6, "スペイン"), "IT": (42.8, 12.8, "イタリア"), "CA": (56.1, -106.3, "カナダ"),
    "MX": (23.6, -102.6, "メキシコ"), "AR": (-38.4, -63.6, "アルゼンチン"), "CL": (-31.8, -71.0, "チリ"),
    "CO": (4.6, -74.1, "コロンビア"), "PE": (-9.2, -75.0, "ペルー"), "VE": (7.5, -66.0, "ベネズエラ"),
    "AU": (-25.3, 133.8, "オーストラリア"), "NZ": (-41.8, 172.8, "ニュージーランド"),
    "PH": (12.9, 121.8, "フィリピン"), "MY": (4.2, 102.2, "マレーシア"), "KH": (12.7, 105.0, "カンボジア"),
    "MM": (21.9, 96.0, "ミャンマー"), "LA": (19.9, 102.5, "ラオス"), "NP": (28.4, 84.1, "ネパール"),
    "LK": (7.9, 80.8, "スリランカ"), "AF": (33.9, 67.7, "アフガニスタン"), "KZ": (48.0, 67.0, "カザフスタン"),
    "UZ": (41.4, 64.6, "ウズベキスタン"), "SA": (24.6, 46.7, "サウジアラビア"), "AE": (24.2, 53.8, "UAE"),
    "IL": (31.0, 34.9, "イスラエル"), "SE": (60.1, 18.6, "スウェーデン"), "NO": (60.5, 8.5, "ノルウェー"),
    "FI": (61.9, 25.7, "フィンランド"), "DK": (56.3, 9.5, "デンマーク"), "BE": (50.5, 4.5, "ベルギー"),
    "CH": (46.8, 8.2, "スイス"), "AT": (47.6, 14.1, "オーストリア"), "CZ": (49.8, 15.5, "チェコ"),
    "SK": (48.7, 19.7, "スロバキア"), "HU": (47.2, 19.5, "ハンガリー"), "GR": (39.1, 21.8, "ギリシャ"),
    "PT": (39.4, -8.2, "ポルトガル"), "IE": (53.4, -8.2, "アイルランド"), "RS": (44.0, 20.8, "セルビア"),
    "HR": (45.1, 15.2, "クロアチア"), "BY": (53.7, 27.9, "ベラルーシ"), "AM": (40.1, 45.0, "アルメニア"),
    "AZ": (40.1, 47.6, "アゼルバイジャン"), "GE": (42.3, 43.7, "ジョージア"), "MD": (47.4, 28.4, "モルドバ"),
    "LV": (56.9, 24.6, "ラトビア"), "EE": (58.6, 25.0, "エストニア"), "MA": (31.8, -6.0, "モロッコ"),
    "DZ": (28.0, 2.6, "アルジェリア"), "TN": (33.9, 9.6, "チュニジア"), "KE": (0.5, 37.9, "ケニア"),
    "ET": (9.1, 40.5, "エチオピア"), "GH": (7.9, -1.2, "ガーナ"), "SN": (14.4, -14.5, "セネガル"),
    "EC": (-1.8, -78.2, "エクアドル"), "BO": (-16.3, -64.0, "ボリビア"), "PY": (-23.4, -58.4, "パラグアイ"),
    "UY": (-32.5, -55.8, "ウルグアイ"), "CR": (9.7, -84.0, "コスタリカ"), "PA": (8.4, -80.8, "パナマ"),
    "DO": (18.7, -70.2, "ドミニカ共和国"), "GT": (15.5, -90.3, "グアテマラ"), "HN": (15.2, -86.2, "ホンジュラス"),
    "MN": (46.9, 103.8, "モンゴル"), "KP": (40.3, 127.5, "北朝鮮"), "LB": (33.9, 35.9, "レバノン"),
    "JO": (31.2, 36.6, "ヨルダン"), "KW": (29.3, 47.5, "クウェート"), "QA": (25.4, 51.2, "カタール"),
    "OM": (21.5, 57.0, "オマーン"), "YE": (15.6, 47.6, "イエメン"), "SY": (34.8, 38.0, "シリア"),
    "AL": (41.2, 20.2, "アルバニア"), "BA": (43.9, 17.7, "ボスニア"), "MK": (41.6, 21.7, "北マケドニア"),
    "ME": (42.7, 19.4, "モンテネグロ"), "SI": (46.2, 14.8, "スロベニア"), "IS": (65.0, -18.7, "アイスランド"),
    "LU": (49.8, 6.1, "ルクセンブルク"), "CY": (35.0, 33.0, "キプロス"), "MT": (35.9, 14.4, "マルタ"),
    "AO": (-12.3, 17.9, "アンゴラ"), "MZ": (-17.3, 35.5, "モザンビーク"), "ZM": (-13.1, 27.8, "ザンビア"),
    "ZW": (-19.0, 29.9, "ジンバブエ"), "TZ": (-6.4, 34.9, "タンザニア"), "UG": (1.4, 32.4, "ウガンダ"),
    "CM": (7.4, 12.3, "カメルーン"), "CI": (7.6, -5.6, "コートジボワール"), "ML": (17.6, -2.0, "マリ"),
    "BF": (12.2, -1.7, "ブルキナファソ"), "NE": (17.6, 8.1, "ニジェール"), "TD": (15.5, 18.7, "チャド"),
    "SD": (12.9, 30.2, "スーダン"), "LY": (26.3, 17.3, "リビア"), "SO": (5.2, 46.2, "ソマリア"),
    "MG": (-19.0, 46.9, "マダガスカル"), "MU": (-20.3, 57.6, "モーリシャス"), "SC": (-4.7, 55.5, "セーシェル"),
    "BZ": (17.2, -88.7, "ベリーズ"), "JM": (18.1, -77.3, "ジャマイカ"), "TT": (10.7, -61.3, "トリニダード"),
    "SR": (3.9, -56.0, "スリナム"), "GY": (4.9, -58.9, "ガイアナ"), "NI": (12.9, -85.0, "ニカラグア"),
    "SV": (13.8, -88.9, "エルサルバドル"), "CU": (21.5, -77.8, "キューバ"), "HT": (19.0, -72.7, "ハイチ"),
    "BS": (25.0, -77.4, "バハマ"), "FJ": (-17.7, 178.1, "フィジー"), "PG": (-6.3, 147.0, "パプアニューギニア"),
    "BN": (4.9, 114.9, "ブルネイ"), "TL": (-8.9, 125.7, "東ティモール"), "BT": (27.5, 90.4, "ブータン"),
    "MV": (3.2, 73.2, "モルディブ"), "TJ": (38.9, 71.3, "タジキスタン"), "KG": (41.2, 74.8, "キルギス"),
    "TM": (39.1, 59.6, "トルクメニスタン"), "PS": (31.9, 35.2, "パレスチナ"), "BH": (26.1, 50.6, "バーレーン"),
}

PORT_SERVICES = {
    22: "SSH", 23: "Telnet", 443: "HTTPS", 80: "HTTP", 8080: "HTTP-alt", 8000: "HTTP-alt",
    2222: "SSH-alt", 3389: "RDP", 445: "SMB", 1433: "MSSQL", 6379: "Redis", 9000: "HTTP-alt",
    5900: "VNC", 21: "FTP", 25: "SMTP", 53: "DNS", 110: "POP3", 993: "IMAPS", 3306: "MySQL",
    5432: "PostgreSQL", 27017: "MongoDB", 161: "SNMP", 123: "NTP", 5060: "SIP",
}


def fetch_all():
    DATA.mkdir(exist_ok=True)
    CACHE.mkdir(exist_ok=True)
    for name, url in FEEDS.items():
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=60) as r:
            blob = r.read()
        if name.endswith(".json"):
            try:
                json.loads(blob)
            except Exception:
                # HTML等が返った場合は前回の正常ファイルを守る（上書きしない）
                print(f"fetch {name}: invalid JSON, kept previous file")
                continue
        (DATA / name).write_bytes(blob)
        print(f"fetched {name}")
    fetch_backfill()
    try:
        fetch_inputs()
    except Exception as ex:
        print(f"inputs fetch skipped: {ex}")


def fetch_backfill():
    """DShield日次サマリ過去14日分を取得し、既存分とマージして保持する（推移グラフ用）。"""
    today = datetime.now(timezone.utc).date()
    start = today - timedelta(days=13)
    url = f"https://isc.sans.edu/api/dailysummary/{start.isoformat()}/{today.isoformat()}?json"
    rows = None
    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=60) as r:
            rows = json.loads(r.read().decode("utf-8"))
        if not isinstance(rows, list):
            raise ValueError("unexpected backfill shape")
    except Exception as ex:
        # 範囲APIがHTMLや空応答を返すことがある。既存の履歴を守り、全体を止めない
        print(f"backfill daily: skipped ({ex}), kept previous history")
    if rows is not None:
        path = DATA / "dshield_daily_history.json"
        merged = {}
        if path.exists():
            for row in json.loads(path.read_text()):
                merged[row["date"]] = row
        for row in rows:
            merged[row["date"]] = {
                "date": row["date"], "records": int(row["records"]),
                "sources": int(row["sources"]), "targets": int(row["targets"]),
            }
        series = [merged[d] for d in sorted(merged)]
        path.write_text(json.dumps(series, ensure_ascii=False, indent=1), encoding="utf-8")
        print(f"backfill daily: {len(series)} days")
    if not IP2COUNTRY_FILE.exists():
        for attempt in (1, 2, 3):
            try:
                req = urllib.request.Request(IP2COUNTRY_URL, headers={"User-Agent": UA})
                with urllib.request.urlopen(req, timeout=120) as r:
                    IP2COUNTRY_FILE.write_bytes(r.read())
                print("fetched ip2country")
                break
            except Exception as ex:
                print(f"ip2country download attempt {attempt} failed: {ex}")
                if attempt == 3:
                    raise
                time.sleep(10)


_PRINTABLE = re.compile(r"[\x20-\x7e]{1,40}")


def clean_cred(s):
    """攻撃者の入力文字列を安全に表示できる形だけ通す（URLデコード後、印字可能ASCIIのみ）。"""
    s = unquote(str(s))
    return s if _PRINTABLE.fullmatch(s) else None


def aggregate_ssh_daily(path, date_str):
    """DShield ssh_daily（CowrieハニーポットのSSH試行ログ）を集計する。生ファイルは96MB級なので集計結果だけ残す。"""
    users, pwds, pairs = Counter(), Counter(), Counter()
    total = 0
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            if line.startswith("#") or "\t" not in line:
                continue
            parts = line.rstrip("\n").split("\t")
            if len(parts) != 5:
                continue
            total += 1
            u, p = clean_cred(parts[3]), clean_cred(parts[4])
            if u:
                users[u] += 1
            if p:
                pwds[p] += 1
            if u and p:
                pairs[(u, p)] += 1
    return {
        "date": date_str,
        "attempts": total,
        "top_users": [{"value": k, "count": v} for k, v in users.most_common(10)],
        "top_passwords": [{"value": k, "count": v} for k, v in pwds.most_common(10)],
        "top_pairs": [{"user": u, "password": p, "count": v} for (u, p), v in pairs.most_common(8)],
    }


def fetch_inputs():
    """昨日の ssh_daily を取得して集計し、生ファイルは消す。"""
    yday = (datetime.now(timezone.utc).date() - timedelta(days=1)).isoformat()
    url = f"https://feeds.dshield.org/feeds/ssh_daily_{yday}"
    tmp = CACHE / f"ssh_daily_{yday}.tmp"
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=300) as r, open(tmp, "wb") as out:
        while True:
            chunk = r.read(1 << 20)
            if not chunk:
                break
            out.write(chunk)
    agg = aggregate_ssh_daily(tmp, yday)
    tmp.unlink()
    (DATA / "inputs_agg.json").write_text(json.dumps(agg, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"inputs: {yday} attempts={agg['attempts']}")


def load_country_lookup():
    starts, ends, codes = [], [], []
    with open(IP2COUNTRY_FILE, newline="") as f:
        for row in csv.reader(f):
            if len(row) < 3:
                continue
            try:
                s = int(ipaddress.IPv4Address(row[0]))
                e = int(ipaddress.IPv4Address(row[1]))
            except ValueError:
                continue
            starts.append(s); ends.append(e); codes.append(row[2].strip())
    return starts, ends, codes


def country_of(ip, starts, ends, codes):
    try:
        v = int(ipaddress.IPv4Address(ip))
    except ValueError:
        return None
    i = bisect.bisect_right(starts, v) - 1
    if i >= 0 and starts[i] <= v <= ends[i]:
        return codes[i]
    return None


def parse_dataplane(path, proto_label):
    entries = []
    period = None
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            if line.startswith("#"):
                if period is None and " - " in line and "20" in line:
                    period = line.lstrip("# ").strip()
                continue
            parts = [p.strip() for p in line.split("|")]
            if len(parts) != 5:
                continue
            asn, asname, ip, lastseen, _cat = parts
            entries.append({
                "proto": proto_label, "asn": asn, "asname": asname,
                "ip": ip, "lastseen": lastseen,
            })
    return entries, period


def mask_ip(ip):
    parts = ip.split(".")
    if len(parts) == 4:
        return ".".join(parts[:3]) + ".x"
    return ip


def main():
    if "--backfill" in sys.argv:
        DATA.mkdir(exist_ok=True)
        fetch_backfill()
        return
    if "--fetch" in sys.argv:
        fetch_all()
    starts, ends, codes = load_country_lookup()

    all_entries = []
    periods = {}
    for fname, label in (("sshpwauth.txt", "SSH"), ("telnetlogin.txt", "Telnet")):
        entries, period = parse_dataplane(DATA / fname, label)
        periods[label] = period
        all_entries.extend(entries)

    proto_counts = Counter(e["proto"] for e in all_entries)
    country_proto = defaultdict(Counter)
    unknown = 0
    for e in all_entries:
        cc = country_of(e["ip"], starts, ends, codes)
        e["cc"] = cc
        if cc:
            country_proto[cc][e["proto"]] += 1
        else:
            unknown += 1

    country_totals = sorted(
        ((cc, sum(c.values()), c) for cc, c in country_proto.items()),
        key=lambda x: -x[1],
    )

    arcs = []
    for cc, total, c in country_totals:
        if cc == "JP" or cc not in CENTROIDS:
            continue
        lat, lon, name = CENTROIDS[cc]
        arcs.append({
            "cc": cc, "name": name, "lat": lat, "lon": lon, "total": total,
            "ssh": c.get("SSH", 0), "telnet": c.get("Telnet", 0),
        })

    top_countries = [
        {
            "cc": cc, "name": CENTROIDS.get(cc, (None, None, cc))[2],
            "total": total, "ssh": c.get("SSH", 0), "telnet": c.get("Telnet", 0),
        }
        for cc, total, c in country_totals[:10]
    ]

    latest = sorted(all_entries, key=lambda e: e["lastseen"], reverse=True)[:24]
    latest_out = []
    for e in latest:
        try:
            dt = datetime.strptime(e["lastseen"], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
            jst = dt.astimezone(JST).strftime("%m-%d %H:%M")
        except ValueError:
            jst = e["lastseen"]
        cc = e["cc"]
        latest_out.append({
            "time_jst": jst, "proto": e["proto"],
            "cc": cc or "??",
            "country": CENTROIDS.get(cc, (None, None, cc or "不明"))[2] if cc else "不明",
            "asname": e["asname"][:28], "ip_masked": mask_ip(e["ip"]),
        })

    # 都市レベル集約（GeoLite2-City があれば）。都市はIP割当に基づく推定で誤差が大きい。
    top_cities, city_arcs = [], []
    mmdb_path = CACHE / "GeoLite2-City.mmdb"
    try:
        import maxminddb  # .venv にインストール
        reader = maxminddb.open_database(str(mmdb_path))
        city_agg = {}
        for e in all_entries:
            rec = reader.get(e["ip"])
            if not rec or "location" not in rec:
                continue
            city_names = (rec.get("city") or {}).get("names") or {}
            city = city_names.get("ja") or city_names.get("en")
            if not city:
                continue
            cc = ((rec.get("country") or {}).get("iso_code")
                  or (rec.get("registered_country") or {}).get("iso_code") or e["cc"])
            key = (city, cc)
            slot = city_agg.setdefault(key, {
                "city": city, "cc": cc,
                "country": CENTROIDS.get(cc, (None, None, cc))[2] if cc else "不明",
                "lat_sum": 0.0, "lon_sum": 0.0, "n": 0, "ssh": 0, "telnet": 0,
            })
            slot["lat_sum"] += rec["location"].get("latitude", 0)
            slot["lon_sum"] += rec["location"].get("longitude", 0)
            slot["n"] += 1
            if e["proto"] == "SSH":
                slot["ssh"] += 1
            else:
                slot["telnet"] += 1
        ranked = sorted(city_agg.values(), key=lambda s: -s["n"])
        for s in ranked[:60]:
            item = {
                "city": s["city"], "cc": s["cc"], "country": s["country"],
                "lat": round(s["lat_sum"] / s["n"], 3), "lon": round(s["lon_sum"] / s["n"], 3),
                "total": s["n"], "ssh": s["ssh"], "telnet": s["telnet"],
            }
            if len(city_arcs) < 50 and s["cc"] != "JP":
                city_arcs.append(item)
            if len(top_cities) < 12:
                top_cities.append(item)
        print(f"cities: {len(city_agg)} groups, top: {[(c['city'], c['total']) for c in top_cities[:3]]}")
    except Exception as ex:
        print(f"city lookup skipped: {ex}")

    # DShield
    topports_raw = json.loads((DATA / "dshield_topports.json").read_text())
    topports = []
    for k in sorted((k for k, v in topports_raw.items() if isinstance(v, dict)),
                    key=lambda x: int(x) if x.isdigit() else 999):
        v = topports_raw[k]
        port = int(v["targetport"])
        topports.append({
            "rank": v["rank"], "port": port,
            "service": PORT_SERVICES.get(port, f"port {port}"),
            "records": int(v["records"]), "sources": int(v["sources"]), "targets": int(v["targets"]),
        })
    try:
        daily_raw = json.loads((DATA / "dshield_dailysummary.json").read_text())
        daily = daily_raw[0] if isinstance(daily_raw, list) else daily_raw
        if not isinstance(daily, dict) or "records" not in daily:
            raise ValueError("unexpected dailysummary shape")
    except Exception:
        # 単日エンドポイントが壊れたら、日次履歴（範囲取得）の最新行で代替する
        hist = json.loads((DATA / "dshield_daily_history.json").read_text())
        daily = hist[-1]
        print(f"dailysummary fallback: using history row {daily.get('date')}")

    snapshot = {
        "generated_at_jst": datetime.now(JST).strftime("%Y-%m-%d %H:%M JST"),
        "dataplane_period_utc": periods.get("SSH") or periods.get("Telnet"),
        "totals": {
            "observed_ips_7d": len(all_entries),
            "ssh_ips": proto_counts.get("SSH", 0),
            "telnet_ips": proto_counts.get("Telnet", 0),
            "countries": len(country_proto),
            "unknown_country": unknown,
        },
        "dshield_daily": {
            "date": daily.get("date"),
            "records": int(daily.get("records", 0)),
            "sources": int(daily.get("sources", 0)),
            "targets": int(daily.get("targets", 0)),
        },
        "topports": topports,
        "inputs": (json.loads((DATA / "inputs_agg.json").read_text(encoding="utf-8"))
                   if (DATA / "inputs_agg.json").exists() else None),
        "top_countries": top_countries,
        "country_all": [
            {
                "cc": cc, "name": CENTROIDS.get(cc, (None, None, cc))[2],
                "total": total, "ssh": c.get("SSH", 0), "telnet": c.get("Telnet", 0),
            }
            for cc, total, c in country_totals
        ],
        "arcs": arcs,
        "top_cities": top_cities,
        "city_arcs": city_arcs,
        "latest": latest_out,
        "japan": {"lat": 36.2, "lon": 138.25},
    }
    out = BASE / "snapshot.json"
    out.write_text(json.dumps(snapshot, ensure_ascii=False, indent=1), encoding="utf-8")
    # 履歴として複製を残す（変化検知の材料。1件数十KB）
    hist_dir = BASE / "history"
    hist_dir.mkdir(exist_ok=True)
    stamp = datetime.now(JST).strftime("%Y%m%d-%H%M%S")
    (hist_dir / f"snapshot-{stamp}.json").write_text(
        json.dumps(snapshot, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"wrote {out}: total={len(all_entries)} countries={len(country_proto)} arcs={len(arcs)} unknown={unknown}")
    print("top5:", [(c["cc"], c["total"]) for c in top_countries[:5]])


if __name__ == "__main__":
    main()
