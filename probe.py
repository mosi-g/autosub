#!/usr/bin/env python3
"""autosub/probe.py — تست کانکیشن‌ها با xray: مرحلهٔ ۱ پیش‌فیلتر TCP، مرحلهٔ ۲ تست کامل.

هر لینک: وصل شدن واقعی HTTP (generate_204) + تست UDP واقعی (DNS روی SOCKS5 UDP ASSOCIATE).
خروجی: work/probe_results.jsonl + work/probe_stats.json
"""
import base64
import concurrent.futures as cf
import json
import os
import re
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.parse

ROOT = os.path.dirname(os.path.abspath(__file__))
WORK = os.path.join(ROOT, "work")
XRAY = os.path.join(ROOT, "bin", "xray")
CFG = json.load(open(os.path.join(ROOT, "config.json")))

SUPPORTED = {"vless", "vmess", "trojan", "ss"}
HTTP_TARGETS = [("www.gstatic.com", 80), ("cp.cloudflare.com", 80)]

_wlock = threading.Lock()


def pad64(s):
    return s + "=" * (-len(s) % 4)


def split_hostport(s):
    if s.startswith("["):  # [v6]:port
        host, _, rest = s[1:].partition("]")
        return host, int(rest.lstrip(":"))
    host, _, port = s.rpartition(":")
    return host, int(port)


# ---------------------------------------------------------------- parse

def parse_vmess(link):
    raw = link[len("vmess://"):].split("#", 1)[0].split("?", 1)[0]
    j = json.loads(base64.b64decode(pad64(raw)))
    addr = str(j.get("add", "")).strip()
    port = int(j.get("port", 0))
    if not addr or not port:
        raise ValueError("vmess empty addr")
    user = {"id": str(j.get("id")), "alterId": int(j.get("aid") or 0),
            "security": j.get("scy") or "auto"}
    params = {k: (j.get(k) or "") for k in
              ("host", "path", "sni", "fp", "alpn", "type", "serviceName")}
    params["host"] = params["host"] or addr
    out = {"protocol": "vmess",
           "settings": {"vnext": [{"address": addr, "port": port,
                                   "users": [user]}]}}
    out["streamSettings"] = build_stream(
        net=j.get("net") or "tcp", sec=j.get("tls") or "",
        params=params, path=params["path"])
    return addr, port, out


def parse_uri(link):
    """vless:// یا trojan:// → (addr, port, outbound)"""
    proto, rest = link.split("://", 1)
    body = rest.split("#", 1)[0]
    userinfo, sep, addrpart = body.rpartition("@")
    if not sep:
        raise ValueError("no @")
    hostport, _, qstr = addrpart.partition("?")
    host, port = split_hostport(hostport)
    if not host or not port:
        raise ValueError("bad addr")
    params = {}
    for k, v in urllib.parse.parse_qsl(qstr, keep_blank_values=True):
        params.setdefault(k, v)
    if proto == "vless":
        user = {"id": userinfo, "encryption": "none"}
        if params.get("flow"):
            user["flow"] = params["flow"]
        out = {"protocol": "vless",
               "settings": {"vnext": [{"address": host, "port": port,
                                       "users": [user]}]}}
    else:  # trojan
        out = {"protocol": "trojan",
               "settings": {"servers": [{"address": host, "port": port,
                                         "password": userinfo}]}}
    params.setdefault("host", params.get("host") or host)
    out["streamSettings"] = build_stream(
        net=params.get("type") or params.get("network") or "tcp",
        sec=params.get("security") or "", params=params,
        path=params.get("path") or "")
    return host, port, out


def parse_ss(link):
    s = link[len("ss://"):]
    s = s.split("#", 1)[0]
    s = s.split("?", 1)[0]  # plugin نادیده گرفته می‌شود
    if "@" in s:
        b64info, sep, hostport = s.rpartition("@")
        try:
            info = base64.b64decode(pad64(b64info)).decode()
        except Exception:
            info = urllib.parse.unquote(b64info)
        host, port = split_hostport(hostport)
    else:
        dec = base64.b64decode(pad64(s)).decode()
        info, _, hostport = dec.rpartition("@")
        host, port = split_hostport(hostport)
    method, _, password = info.partition(":")
    if not method or not password:
        raise ValueError("bad ss")
    out = {"protocol": "shadowsocks",
           "settings": {"servers": [{"address": host, "port": port,
                                     "method": method, "password": password}]}}
    return host, port, out


def build_stream(net, sec, params, path):
    net = str(net or "tcp").lower()
    # در برخی vmessها «tls» بولین است نه رشته
    if sec is True:
        sec = "tls"
    elif sec is False or sec is None:
        sec = ""
    else:
        sec = str(sec).lower()
    ss = {}
    host = str(params.get("host") or "")
    path = str(path or "")
    if net in ("", "tcp"):
        pass
    elif net == "ws":
        ss["network"] = "ws"
        hdr = {"Host": host} if host else {}
        ss["wsSettings"] = {"path": path or "/", "headers": hdr}
    elif net == "grpc":
        ss["network"] = "grpc"
        ss["grpcSettings"] = {
            "serviceName": params.get("serviceName") or path or ""}
    elif net in ("h2", "http"):
        ss["network"] = "http"
        ss["httpSettings"] = {"path": path or "/",
                              "host": [host] if host else []}
    elif net == "xhttp":
        ss["network"] = "xhttp"
        ss["xhttpSettings"] = {"path": path or "/"}
        if host:
            ss["xhttpSettings"]["host"] = host
    elif net == "kcp":
        ss["network"] = "kcp"
        ss["kcpSettings"] = {
            "mtu": 1350, "tti": 50, "uplinkCapacity": 12,
            "downlinkCapacity": 50, "congestion": False,
            "readBufferSize": 1, "writeBufferSize": 1,
            "header": {"type": params.get("type") or "none"}}
    elif net == "quic":
        ss["network"] = "quic"
        ss["quicSettings"] = {"security": params.get("sec") or "none",
                              "key": params.get("key") or ""}
    else:
        ss["network"] = net

    if sec == "tls":
        ss["security"] = "tls"
        tls = {}
        sni = str(params.get("sni") or params.get("peer") or host or "")
        if sni and net != "kcp":
            tls["serverName"] = sni
        if params.get("fp"):
            tls["fingerprint"] = str(params["fp"])
        if params.get("alpn"):
            tls["alpn"] = [a for a in str(params["alpn"]).split(",") if a]
        ss["tlsSettings"] = tls
    elif sec == "reality":
        ss["security"] = "reality"
        ss["realitySettings"] = {
            "serverName": params.get("sni") or "",
            "fingerprint": params.get("fp") or "chrome",
            "publicKey": params.get("pbk") or "",
            "shortId": params.get("sid") or "",
            "spiderX": params.get("spx") or ""}
    return ss


def parse_link(link):
    proto = link.split("://", 1)[0].lower()
    if proto == "vmess":
        return parse_vmess(link)
    if proto in ("vless", "trojan"):
        return parse_uri(link)
    if proto == "ss":
        return parse_ss(link)
    raise ValueError(f"proto_unsupported:{proto}")


# ---------------------------------------------------------------- socks5

def _socks5_connect(sp, dest_host, dest_port, timeout):
    s = socket.create_connection(("127.0.0.1", sp), timeout)
    s.settimeout(timeout)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        s.close()
        raise OSError("socks handshake")
    hb = dest_host.encode()
    req = (b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb
           + struct.pack("!H", dest_port))
    s.sendall(req)
    hdr = s.recv(4)
    if len(hdr) < 4 or hdr[1] != 0:
        s.close()
        raise OSError(f"socks connect rep={hdr[1:2]!r}")
    atyp = hdr[3]
    if atyp == 1:
        s.recv(6)
    elif atyp == 3:
        n = s.recv(1)[0]
        s.recv(n + 2)
    else:
        s.recv(18)
    return s


def tcp_http_test(sp, timeout):
    """HTTP واقعی از درون تونل → True/False + میلی‌ثانیه."""
    for host, port in HTTP_TARGETS:
        t0 = time.time()
        s = None
        try:
            s = _socks5_connect(sp, host, port, timeout)
            req = (f"GET /generate_204 HTTP/1.1\r\nHost: {host}\r\n"
                   f"Connection: close\r\n\r\n").encode()
            s.sendall(req)
            buf = b""
            while b" " not in buf or len(buf) < 12:
                chunk = s.recv(256)
                if not chunk:
                    break
                buf += chunk
                if len(buf) > 512:
                    break
            line = buf.split(b"\r\n", 1)[0].decode("latin-1", "ignore")
            if line.startswith("HTTP/") and " 204" in line:
                return True, round((time.time() - t0) * 1000)
            # برخی سرورها 200 می‌دهند ولی مسیر باز است = تونل کار می‌کند
            if line.startswith("HTTP/") and " 200" in line:
                return True, round((time.time() - t0) * 1000)
        except Exception:
            pass
        finally:
            if s:
                try:
                    s.close()
                except Exception:
                    pass
    return False, None


def dns_query(txid, name):
    hdr = txid + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    q = b"".join(bytes([len(x)]) + x.encode() for x in name.split("."))
    return hdr + q + b"\x00\x01\x00\x01"


def udp_test(sp, timeout):
    """DNS واقعی از درون SOCKS5 UDP ASSOCIATE → True/False."""
    s = None
    us = None
    try:
        s = socket.create_connection(("127.0.0.1", sp), timeout)
        s.settimeout(timeout)
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) != b"\x05\x00":
            return False
        s.sendall(b"\x05\x03\x00\x01" + b"\x00" * 6)
        hdr = s.recv(4)
        if len(hdr) < 4 or hdr[1] != 0:
            return False
        atyp = hdr[3]
        if atyp == 1:
            ip = socket.inet_ntoa(s.recv(4))
            port = struct.unpack("!H", s.recv(2))[0]
        elif atyp == 3:
            n = s.recv(1)[0]
            ip = socket.inet_ntoa(s.recv(4)) if False else "127.0.0.1"
            s.recv(n)  # نام دامنه
            port = struct.unpack("!H", s.recv(2))[0]
        else:
            s.recv(16)
            port = struct.unpack("!H", s.recv(2))[0]
            ip = "127.0.0.1"
        if ip in ("0.0.0.0", ""):
            ip = "127.0.0.1"
        txid = b"\x7a\x11"
        q = dns_query(txid, "google.com")
        pkt = (b"\x00\x00\x00\x01"  # RSV FRAG ATYP=IPv4
               + socket.inet_aton("8.8.8.8") + struct.pack("!H", 53) + q)
        us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        us.settimeout(timeout)
        deadline = time.time() + timeout
        while time.time() < deadline:
            us.sendto(pkt, (ip, port))
            try:
                data, _addr = us.recvfrom(2048)
            except socket.timeout:
                continue
            if len(data) < 10 or data[0] != 0:
                continue
            at = data[3]
            if at == 1:
                off = 4 + 4 + 2
            elif at == 3:
                off = 4 + 1 + data[4] + 2
            else:
                off = 4 + 16 + 2
            payload = data[off:]
            if (len(payload) >= 4 and payload[:2] == txid
                    and (payload[2] >> 7) == 1):
                return True
        return False
    except Exception:
        return False
    finally:
        for x in (us, s):
            if x:
                try:
                    x.close()
                except Exception:
                    pass


# ---------------------------------------------------------------- xray run

def fetch_cert_pin(addr, port, servername, timeout=3.0):
    """handshake دستی TLS و برگرداندن sha256 گواهی (برای pinnedPeerCertSha256).

    در xray 26 «allowInsecure» حذف شده؛ راه معادل، پین کردن همان گواهی است
    تا گواهی‌های self-signed/نامعتبر هم قابل تست باشند.
    """
    import hashlib
    import ssl
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((addr, port), timeout) as s:
            s.settimeout(timeout)
            host_sni = servername if servername else None
            with ctx.wrap_socket(s, server_hostname=host_sni) as ss:
                der = ss.getpeercert(binary_form=True)
                if not der:
                    return None
                return hashlib.sha256(der).hexdigest()
    except Exception:
        return None


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def wait_socks(port, proc, budget=2.0):
    end = time.time() + budget
    while time.time() < end:
        if proc.poll() is not None:
            return False
        try:
            s = socket.create_connection(("127.0.0.1", port), 0.2)
            s.close()
            return True
        except OSError:
            time.sleep(0.1)
    return False


def make_xray_cfg(outbound, sp):
    return {
        "log": {"loglevel": "error"},
        "inbounds": [{"listen": "127.0.0.1", "port": sp, "protocol": "socks",
                      "settings": {"auth": "noaccount", "udp": True}}],
        "outbounds": [outbound, {"protocol": "freedom", "tag": "direct"}],
    }


def test_one(link, repo, idx, rounds=1):
    """تست کامل یک لینک (rounds = تعداد دور تست مستقل برای پایداری)."""
    rec = {"link": link, "repo": repo, "proto": link.split("://", 1)[0],
           "tcp": False, "udp": False, "ms": None, "err": ""}
    try:
        addr, port, outbound = parse_link(link)
    except ValueError as e:
        msg = str(e)
        rec["err"] = ("proto_unsupported" if msg.startswith("proto_unsupported")
                      else f"parse:{msg}")
        return rec
    rec["host"] = addr
    rec["port"] = port

    ss = outbound.get("streamSettings", {})
    sec = ss.get("security") or ""
    pin = None
    short_http = False
    if sec == "tls":
        servername = (ss.get("tlsSettings") or {}).get("serverName") or ""
        if not servername and not is_ip(addr):
            servername = addr
        pin = fetch_cert_pin(addr, port, servername or None,
                             CFG.get("pin_timeout", 3.0))
        rec["pin"] = bool(pin)
        if pin:
            ss.setdefault("tlsSettings", {})["pinnedPeerCertSha256"] = pin
        else:
            # پین نگرفتیم → شاید سرور فقط با uTLS جواب دهد؛ بدون پین و کوتاه
            short_http = True

    def run_once():
        sp = free_port()
        cfg_path = os.path.join(WORK, "xcfg", f"{idx}.json")
        os.makedirs(os.path.dirname(cfg_path), exist_ok=True)
        with open(cfg_path, "w") as f:
            json.dump(make_xray_cfg(outbound, sp), f)
        proc = subprocess.Popen(
            [XRAY, "run", "-c", cfg_path],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        try:
            if not wait_socks(sp, proc):
                log = ""
                try:
                    log = proc.communicate(timeout=2)[0]
                except Exception:
                    pass
                rec["err"] = ("cipher_unsupported"
                              if "unknown cipher" in log else "xray_died")
                rec["xlog"] = re.sub(r"\s+", " ", log)[-300:]
                return False
            http_to = (CFG["test_timeout"] if not short_http
                       else min(CFG["test_timeout"], 3))
            tcp_ok, ms = tcp_http_test(sp, http_to)
            rec["tcp"] = tcp_ok
            rec["ms"] = ms
            if not tcp_ok:
                rec["err"] = "http_fail"
                return False
            rec["udp"] = udp_test(sp, CFG["udp_timeout"])
            if not rec["udp"]:
                rec["err"] = "udp_fail"
            return True
        except Exception as e:
            rec["err"] = f"exc:{type(e).__name__}:{e}"
            return False
        finally:
            proc.kill()
            try:
                proc.communicate(timeout=2)
            except Exception:
                pass
            try:
                os.remove(cfg_path)
            except OSError:
                pass

    try:
        ok = run_once()
        rounds_passed = 1 if (rec["tcp"] and rec["udp"]) else 0
        # اگر پین رد شد (سرور گواهی دیگری داد) → بدون پین یک بار دیگر
        if not ok and pin and "unrecognized" in rec.get("xlog", ""):
            ss.get("tlsSettings", {}).pop("pinnedPeerCertSha256", None)
            rec.pop("xlog", None)
            rec["err"] = ""
            rec["tcp"] = False
            rec["udp"] = False
            ok = run_once()
            rounds_passed = 1 if (rec["tcp"] and rec["udp"]) else 0
        # دورهای تکمیلی پایداری: هر بار اتصال مستقل جدید؛ شکست = متوقف
        for rnd in range(2, rounds + 1):
            if not (rec["tcp"] and rec["udp"]):
                break
            rec["tcp"] = False
            rec["udp"] = False
            rec["err"] = ""
            run_once()
            if rec["tcp"] and rec["udp"]:
                rounds_passed += 1
            else:
                rec["err"] = f"round{rnd}_fail"
        rec["rounds_passed"] = rounds_passed
        rec["stable"] = (rounds_passed == rounds)
        return rec
    finally:
        pass


def is_ip(a):
    return bool(re.fullmatch(r"[0-9a-fA-F:.]+", a))


def prefilter(cands, timeout):
    """اتصال TCP سریع به آدرس:پورت بدون xray."""
    def check(c):
        try:
            s = socket.create_connection((c["host"], c["port"]), timeout)
            s.close()
            return c
        except OSError:
            return None
    ok = []
    with cf.ThreadPoolExecutor(max_workers=60) as ex:
        for r in ex.map(check, cands):
            if r:
                ok.append(r)
    return ok


def main():
    t0 = time.time()
    raw = [l.strip() for l in open(os.path.join(WORK, "raw_links.txt"))
           if l.strip()]
    # مرحلهٔ ۰: پارس + حذف تکرار + پروتکل‌های پشتیبانی‌شده
    seen = set()
    cands, stats = [], {"raw": len(raw), "parsed": 0, "dup": 0,
                        "proto_unsupported": 0, "parse_error": 0}
    for lk in raw:
        proto = lk.split("://", 1)[0].lower()
        if proto not in SUPPORTED:
            stats["proto_unsupported"] += 1
            continue
        try:
            addr, port, _ = parse_link(lk)
        except ValueError:
            stats["parse_error"] += 1
            continue
        key = f"{proto}|{addr}:{port}|{lk[len(proto)+3:][:24]}"
        if key in seen:
            stats["dup"] += 1
            continue
        seen.add(key)
        cands.append({"link": lk, "host": addr, "port": port})
    stats["parsed"] = len(cands)
    print(f"stage0: {stats}", flush=True)

    # مرحلهٔ ۱: پیش‌فیلتر TCP
    alive = prefilter(cands, CFG["tcp_precheck_timeout"])
    stats["tcp_precheck_pass"] = len(alive)
    print(f"stage1 prefilter: {len(alive)}/{len(cands)} reachable "
          f"({time.time()-t0:.0f}s)", flush=True)

    # مرحلهٔ ۲: تست کامل موازی با xray
    results = []
    done = [0]
    lock = threading.Lock()

    def work(i_c):
        i, c = i_c
        r = test_one(c["link"], "", i)
        with lock:
            done[0] += 1
            if done[0] % 100 == 0:
                print(f"  tested {done[0]}/{len(alive)} "
                      f"({time.time()-t0:.0f}s)", flush=True)
        return r

    with cf.ThreadPoolExecutor(max_workers=CFG["probe_workers"]) as ex:
        for r in ex.map(work, list(enumerate(alive))):
            results.append(r)

    # خروجی
    with open(os.path.join(WORK, "probe_results.jsonl"), "w") as f:
        for r in results:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")

    tcp_pass = [r for r in results if r["tcp"]]
    udp_pass = [r for r in tcp_pass if r["udp"]]
    stats.update({
        "tested": len(results),
        "tcp_pass": len(tcp_pass),
        "udp_pass": len(udp_pass),
        "xray_died": sum(1 for r in results if r["err"] == "xray_died"),
        "tls_handshake_fail": sum(
            1 for r in results if r["err"] == "tls_handshake_fail"),
        "http_fail": sum(1 for r in results if r["err"] == "http_fail"),
        "udp_fail": sum(1 for r in results if r["err"] == "udp_fail"),
        "elapsed_sec": round(time.time() - t0, 1),
    })
    ms = sorted(r["ms"] for r in tcp_pass if r.get("ms"))
    if ms:
        stats["ms_p50"] = ms[len(ms) // 2]
        stats["ms_p90"] = ms[int(len(ms) * 0.9)]
    with open(os.path.join(WORK, "probe_stats.json"), "w") as f:
        json.dump(stats, f, ensure_ascii=False, indent=1)
    print(f"done: {stats}", flush=True)


if __name__ == "__main__":
    sys.exit(main())
