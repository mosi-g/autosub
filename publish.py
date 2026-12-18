#!/usr/bin/env python3
"""autosub/publish.py — خروجی نهایی: ۱۰۰ کانفیگ پایدار، UDP‌دار، با تقسیم مساوی کشوری.

مراحل:
  ۱) اگر نتایج پایداری (۵ بار تست) قدیمی‌تر از تست اولیه باشد → خودش اجرا می‌کند
  ۲) تشخیص کشور سرور با GeoIP آفلاین
  ۳) سهمیه مساوی TR/US/DE؛ کمبود هر کشور از مازاد بقیه جبران می‌شود
  ۴) خروجی ۱۰۰ لینک (ترکیبی چرخشی) → sub/<token> (base64)
"""
import base64
import concurrent.futures as cf
import json
import os
import socket
import sys
import time

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)
WORK = os.path.join(ROOT, "work")
SUB = os.path.join(ROOT, "sub")
CFG = json.load(open(os.path.join(ROOT, "config.json")))

import maxminddb  # noqa: E402
import probe  # noqa: E402

_geo = None


def country_of(host):
    global _geo
    if _geo is None:
        _geo = maxminddb.open_database(CFG["geoip_db"])
    ip = host
    if not _is_ip(host):
        try:
            ip = socket.getaddrinfo(host, None, socket.AF_INET)[0][4][0]
        except OSError:
            try:
                ip = socket.getaddrinfo(host, None, socket.AF_INET6)[0][4][0]
            except OSError:
                return None
    try:
        rec = _geo.get(ip)
    except Exception:
        return None
    if not rec:
        return None
    return (rec.get("country") or {}).get("iso_code")


def _is_ip(s):
    import re
    return bool(re.fullmatch(r"[0-9a-fA-F:.]+", s))


def ensure_stability():
    """نتایج پایداری را در صورت نیاز (قدیمی/نبودن) با ۵ دور تست می‌سازد."""
    pr = os.path.join(WORK, "probe_results.jsonl")
    sr = os.path.join(WORK, "stabilize_results.jsonl")
    if os.path.exists(sr) and os.path.exists(pr) and \
            os.path.getmtime(sr) >= os.path.getmtime(pr):
        return
    rows = [json.loads(l) for l in open(pr)]
    ok = [r for r in rows if r.get("tcp") and r.get("udp")]
    ok.sort(key=lambda r: r.get("ms") or 9e9)
    cands = ok[:CFG["stability_candidates"]]
    rounds = CFG["stability_rounds"]
    print(f"stability: {len(cands)} candidates x {rounds} rounds", flush=True)
    t0 = time.time()

    def work(pair):
        i, r = pair
        return probe.test_one(r["link"], r.get("repo", ""),
                              50000 + i, rounds=rounds)

    results = []
    with cf.ThreadPoolExecutor(max_workers=CFG["probe_workers"]) as ex:
        for n, res in enumerate(ex.map(work, list(enumerate(cands))), 1):
            results.append(res)
            if n % 50 == 0:
                print(f"  stabilized {n}/{len(cands)} "
                      f"({time.time()-t0:.0f}s)", flush=True)
    with open(sr, "w") as f:
        for r in results:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    stable = sum(1 for r in results if r.get("stable"))
    print(f"stability done: {stable}/{len(results)} stable "
          f"({time.time()-t0:.0f}s)", flush=True)


def pick_100(stable_rows):
    """سهمیه مساوی کشوری + جبران کمبود از مازاد بقیه."""
    quota = dict(CFG["country_quota"])
    total = CFG["output_count"]
    pools = {}
    unclassified = []
    for r in sorted(stable_rows, key=lambda x: x.get("ms") or 9e9):
        c = country_of(r["host"])
        r["country"] = c
        if c in quota:
            pools.setdefault(c, []).append(r)
        else:
            unclassified.append(r)

    selected, leftover = [], []
    for c, q in quota.items():
        got = pools.get(c, [])
        selected.extend(got[:q])
        leftover.extend(got[q:])
    # جبران کمبود از مازاد کشورها (سریع‌ترها اول)
    leftover.sort(key=lambda x: x.get("ms") or 9e9)
    for c, q in quota.items():
        have = sum(1 for r in selected if r.get("country") == c)
        need = q - have
        if need > 0:
            take = [r for r in leftover if r.get("country") != c][:need]
            # کمبود کشور c از بقیه پر می‌شود؛ اگر نشد از همان باقی‌ماندهٔ c
            selected.extend(take)
            leftover = [r for r in leftover if r not in take]
    # هنوز به ۱۰۰ نرسیدیم؟ از کل باقی‌مانده
    if len(selected) < total:
        rest = leftover + unclassified
        rest.sort(key=lambda x: x.get("ms") or 9e9)
        selected.extend(rest[:total - len(selected)])
    selected = selected[:total]

    # ترتیب چرخشی: یکی‌یکی بین کشورها تا مخلوط یکنواخت بماند
    by_c = {}
    for r in selected:
        by_c.setdefault(r.get("country") or "??", []).append(r)
    ordered, keys = [], sorted(by_c)
    while any(by_c.get(k) for k in keys):
        for k in keys:
            if by_c.get(k):
                ordered.append(by_c[k].pop(0))
    return ordered, pools


def main():
    ensure_stability()
    sr = os.path.join(WORK, "stabilize_results.jsonl")
    rows = [json.loads(l) for l in open(sr)]
    stable_rows = [r for r in rows if r.get("stable")]
    if not stable_rows:
        print("no stable configs — nothing published", flush=True)
        json.dump({"published": 0, "stable": 0, "error": "no_stable"},
                  open(os.path.join(WORK, "publish_stats.json"), "w"))
        sys.exit(3)

    ordered, pools = pick_100(stable_rows)
    plain = "\n".join(r["link"] for r in ordered) + "\n"
    b64 = base64.b64encode(plain.encode()).decode()

    token = CFG["sub_token"]
    os.makedirs(SUB, exist_ok=True)
    open(os.path.join(SUB, "plain.txt"), "w").write(plain)
    open(os.path.join(SUB, token), "w").write(b64)

    from collections import Counter
    stats = {
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "tested_round1": sum(1 for _ in open(os.path.join(
            WORK, "probe_results.jsonl"))),
        "candidates_stability": len(rows),
        "stable": len(stable_rows),
        "published": len(ordered),
        "published_countries": dict(Counter(
            r.get("country") or "??" for r in ordered)),
        "stable_by_country": {c: len(v) for c, v in pools.items()},
        "protocols": dict(Counter(r["proto"] for r in ordered)),
        "ms_p50": sorted(r.get("ms") or 0 for r in ordered)[len(ordered)//2],
    }
    json.dump(stats, open(os.path.join(WORK, "publish_stats.json"), "w"),
              ensure_ascii=False, indent=1)
    print(f"published {len(ordered)} configs "
          f"({stats['published_countries']}) -> sub/{token}", flush=True)


if __name__ == "__main__":
    main()
