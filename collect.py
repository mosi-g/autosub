#!/usr/bin/env python3
"""autosub/collect.py — جمع‌آوری کانکیشن‌های رایگان از ریپوهای فعال GitHub (بدون AI).

خروجی: work/raw_links.txt (یک لینک در هر خط) + work/collect_stats.json
"""
import base64
import json
import os
import re
import socket
import sys
import tarfile
import time
import urllib.parse
import urllib.request
from datetime import date, timedelta

ROOT = os.path.dirname(os.path.abspath(__file__))
WORK = os.path.join(ROOT, "work")
CFG = json.load(open(os.path.join(ROOT, "config.json")))
UA = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0 autosub/1.0"

# ریپوهای شناخته‌شدهٔ مرجع (اسامی درست/جایگزین بعد از ری‌نیم — ۲۰۲۶-۱۲-۱۷ چک شد)
CURATED = [
    "mahdibland/V2RayAggregator",
    "barry-far/V2ray-Config",
    "Pawdroid/Free-servers",
    "ermaozi/get_subscribe",
    "ripaojiedian/freenode",
    "MhdiTaheri/V2rayCollector",
    "peasoft/NoMoreWalls",
    "free-nodes/v2rayfree",
    "mfuu/FreeProxies",
    "igareck/vpn-configs-for-russia",
    "MatinGhanbari/v2ray-configs",
    "0xRadikal/Free-v2ray-Configs",
    "V2RayRoot/V2RayConfig",
    "wenxig/alvin9999-sub",
]

ALLOWED_EXT = {".txt", ".conf", ".json", ".md", ".yaml", ".yml", ".ini",
               ".b64", ".sub", ".list", ".csv", ".text", ""}

LINK_RE = re.compile(
    r'(?:(?:vless|vmess|trojan|ss|ssr|hysteria2|hy2|tuic|wireguard)://'
    r'[^\s"\'<>`\\\]}|,;]+)'
)
TRAIL_JUNK = ".,;:|\"'`)>]}\x00"


class LimitedReader:
    """file wrapper با سقف بایت خوانده‌شده (برای تاربال‌های حجیم)."""

    def __init__(self, fp, max_bytes):
        self.fp = fp
        self.max = max_bytes
        self.read_total = 0

    def read(self, n=-1):
        if self.read_total >= self.max:
            raise OSError("size cap reached")
        if n < 0 or n > self.max - self.read_total:
            n = self.max - self.read_total
        data = self.fp.read(n)
        self.read_total += len(data)
        return data

    def close(self):
        try:
            self.fp.close()
        except Exception:
            pass


def http_get(url, timeout=30, max_bytes=None, headers=None):
    h = {"User-Agent": UA, "Accept": "*/*"}
    if headers:
        h.update(headers)
    req = urllib.request.Request(url, headers=h)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        if max_bytes:
            data = r.read(max_bytes + 1)
            return data[:max_bytes], len(data) > max_bytes
        return r.read(), False


def clean_link(link):
    link = link.rstrip(TRAIL_JUNK)
    # پدینگ ناقص base64 در انتهای vmess
    return link


def extract_links(text):
    out = set()
    for m in LINK_RE.findall(text):
        c = clean_link(m)
        if len(c) > 20:
            out.add(c)
    # خطوطی که کل‌شان base64 است (فایل ساب استاندارد)
    for line in text.splitlines():
        s = line.strip()
        if len(s) < 60 or not re.fullmatch(r"[A-Za-z0-9+/=]+", s):
            continue
        try:
            pad = "=" * (-len(s) % 4)
            dec = base64.b64decode(s + pad).decode("utf-8", "ignore")
        except Exception:
            continue
        if "://" in dec:
            for m in LINK_RE.findall(dec):
                c = clean_link(m)
                if len(c) > 20:
                    out.add(c)
    return out


def link_key(link):
    """کلید یکتا برای حذف تکرار: پروتکل|آدرس:پورت|بخشی از شناسه."""
    try:
        proto, rest = link.split("://", 1)
    except ValueError:
        return link[:80]
    if proto == "vmess":
        try:
            raw = rest.split("#", 1)[0].split("?", 1)[0]
            pad = "=" * (-len(raw) % 4)
            j = json.loads(base64.b64decode(raw + pad))
            return f"vmess|{j.get('add')}:{j.get('port')}|{str(j.get('id'))[:24]}"
        except Exception:
            pass
    body = rest.split("#", 1)[0]
    m = re.match(r"(?:[^@]*@)?([^:/?#]+):(\d+)", body)
    if m:
        ident = ""
        if "@" in body:
            ident = body.split("@", 1)[0][:24]
        return f"{proto}|{m.group(1)}:{m.group(2)}|{ident}"
    return f"{proto}|{body[:60]}"


def search_repos():
    """ریپوهای فعال (pushed اخیر) از GitHub Search — سقف 100."""
    found = {}
    since = (date.today() - timedelta(days=CFG["active_days"])).isoformat()
    for q in CFG["search_queries"]:
        qq = urllib.parse.quote(f"{q} pushed:>={since}")
        url = (f"https://api.github.com/search/repositories?q={qq}"
               f"&sort=updated&order=desc&per_page=100")
        try:
            data, _ = http_get(url, timeout=25, headers={
                "Accept": "application/vnd.github+json"})
            d = json.loads(data)
        except Exception as e:
            print(f"search '{q}' error: {e}", flush=True)
            continue
        items = d.get("items", [])
        print(f"search '{q}': {len(items)} hits (total {d.get('total_count')})",
              flush=True)
        for it in items:
            full = it.get("full_name")
            if not full or it.get("fork"):
                continue
            if it.get("stargazers_count", 0) < 10:
                continue  # کف ستاره برای حذف ریپوهای زباله
            sz = it.get("size", 0)
            if sz > CFG["tarball_max_mb"] * 1024:
                continue
            found[full] = {
                "pushed": it.get("pushed_at"),
                "stars": it.get("stargazers_count", 0),
                "size_kb": sz,
                "via": "search",
            }
        time.sleep(6)  # سهمیهٔ Search: 10 درخواست در دقیقه
    return found


def repo_meta(name):
    """بررسی فعال‌بودن ریپو با feed اتم کامیت‌ها (بدون سهمیهٔ API)."""
    for branch in ("main", "master"):
        try:
            data, _ = http_get(
                f"https://github.com/{name}/commits/{branch}.atom", timeout=15)
        except Exception:
            continue
        m = re.search(rb"<updated>(\d{4}-\d{2}-\d{2})", data)
        if m:
            return {"pushed": m.group(1).decode(), "default_branch": branch}
    print(f"meta {name}: no atom feed (missing/inactive?)", flush=True)
    return None


def repo_links(repo, branch):
    """دانلود تاربال ریپو و استخراج لینک از فایل‌های متنی."""
    url = f"https://codeload.github.com/{repo}/tar.gz/refs/heads/{branch}"
    links = set()
    files = 0
    cap_hit = False
    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        resp = urllib.request.urlopen(req, timeout=60)
        lr = LimitedReader(resp, CFG["tarball_max_mb"] * 1024 * 1024)
        try:
            with tarfile.open(fileobj=lr, mode="r|gz") as tf:
                for member in tf:
                    if files > 4000:
                        break
                    if not member.isfile():
                        continue
                    if member.size > CFG["file_max_mb"] * 1024 * 1024:
                        continue
                    ext = os.path.splitext(member.name)[1].lower()
                    base = os.path.basename(member.name).lower()
                    if ext not in ALLOWED_EXT and not base.startswith("sub"):
                        continue
                    f = tf.extractfile(member)
                    if f is None:
                        continue
                    try:
                        raw = f.read(min(member.size,
                                         CFG["file_max_mb"] * 1024 * 1024))
                    except Exception:
                        continue
                    files += 1
                    txt = raw.decode("utf-8", "ignore")
                    if "://" not in txt and "=" not in txt:
                        continue
                    links |= extract_links(txt)
        except OSError:
            cap_hit = True  # سقف تاربال رسید — لینک‌های تا اینجا معتبرند
        resp.close()
    except Exception as e:
        print(f"  {repo}@{branch}: SKIP ({type(e).__name__}: {e})",
              flush=True)
        return None
    if cap_hit:
        print(f"  {repo}@{branch}: tarball cap, partial ({len(links)} links)",
              flush=True)
    return links


def main():
    os.makedirs(WORK, exist_ok=True)
    t0 = time.time()
    repos = {}

    # ۱) ریپوهای مرجع: بررسی فعال‌بودن
    for name in CURATED:
        m = repo_meta(name)
        if not m:
            continue
        pushed = m.get("pushed") or ""
        cutoff = (date.today() - timedelta(days=CFG["active_days"])).isoformat()
        if pushed[:10] >= cutoff:
            m["via"] = "curated"
            repos[name] = m
        else:
            print(f"curated {name}: inactive (pushed {pushed[:10]})",
                  flush=True)
        time.sleep(0.5)

    # ۲) ریپوهای فعال از جست‌وجو (ستاره‌دارترها اول، به‌هم‌زدن روزانه برای چرخش پوشش)
    import random
    rng = random.Random(date.today().isoformat())
    found = search_repos()
    extra = [n for n in found if n not in repos]
    rng.shuffle(extra)
    extra.sort(key=lambda n: -found[n].get("stars", 0))
    for name in extra:
        if len(repos) >= CFG["max_repos"]:
            break
        repos[name] = found[name]

    # سقف ۱۰۰ ریپو — مرجع‌ها اول، سپس جست‌وجو
    curated = [n for n in repos if repos[n].get("via") == "curated"]
    searched = [n for n in repos if repos[n].get("via") != "curated"]
    names = (curated + searched)[:CFG["max_repos"]]
    print(f"repos selected: {len(names)} (curated {len(curated)})",
          flush=True)

    # ۳) دانلود و استخراج — سقف لینک جدید هر ریپو + سقف کل
    all_links = {}   # key -> {link, repo}
    per_repo = {}
    per_repo_quota = 400
    for i, name in enumerate(names, 1):
        meta = repos[name]
        branch = meta.get("default_branch") or "main"
        links = repo_links(name, branch)
        if links is None and branch == "main":
            links = repo_links(name, "master")
        if links is None:
            links = set()
        added = 0
        for lk in links:
            k = link_key(lk)
            if k in all_links:
                continue
            if added >= per_repo_quota:
                break
            all_links[k] = {"link": lk, "repo": name}
            added += 1
        per_repo[name] = {"found": len(links), "new": added}
        print(f"[{i}/{len(names)}] {name}: {len(links)} links, {added} new",
              flush=True)
        if len(all_links) >= CFG["max_links"]:
            print("max_links cap reached", flush=True)
            break

    # ۴) خروجی
    items = list(all_links.values())
    with open(os.path.join(WORK, "raw_links.txt"), "w") as f:
        for it in items:
            f.write(it["link"] + "\n")

    protos = {}
    for it in items:
        p = it["link"].split("://", 1)[0]
        protos[p] = protos.get(p, 0) + 1

    stats = {
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "repos_tried": len(names),
        "repos_ok": sum(1 for v in per_repo.values() if v["found"] > 0),
        "unique_links": len(items),
        "protocols": protos,
        "per_repo": per_repo,
        "elapsed_sec": round(time.time() - t0, 1),
    }
    with open(os.path.join(WORK, "collect_stats.json"), "w") as f:
        json.dump(stats, f, ensure_ascii=False, indent=1)
    print(f"done: {len(items)} unique links from "
          f"{stats['repos_ok']}/{len(names)} repos in "
          f"{stats['elapsed_sec']}s", flush=True)


if __name__ == "__main__":
    sys.exit(main())
