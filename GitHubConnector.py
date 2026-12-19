# -*- coding: utf-8 -*-
"""
GitHub 连接器 v3.0  ——  本地 HTTPS 加速代理（纯标准库，零依赖，无需管理员）

原理：
  · 在本机起一个只处理 GitHub 系域名的 MITM 代理（127.0.0.1:7810），用本地 CA 给每个域名现签证书；
  · 上游不走系统 DNS、不信任被污染的 hosts：内置 GitHub 真实 IP 池，按域名分别维护，挑最快/最近的线路；
  · 每条请求失败自动换 IP 重试；慢的时候并行“对冲”多条线路，谁先回谁赢（只对幂等请求）；
  · 上游按 IP 复用 keep-alive 连接；静态资源（githubassets / githubusercontent）落盘缓存，二次访问秒开；
  · 用 Windows 当前用户 PAC（AutoConfigURL）只把 GitHub 域名指到本代理，其余流量完全不动；
  · 本地 CA 只装进“当前用户”受信任根，停止/卸载时可还原。

命令：
  --start      启动（后台守护进程）并接管；已运行则显示状态
  --stop       停止并还原 PAC
  --status     查看状态
  --uninstall  停止 + 还原 PAC + 删除当前用户根证书
  --daemon     内部：守护进程本体
  --no-pac     内部/调试：只起代理，不写系统 PAC
  --no-open    启动后不自动打开面板
  --reset      重置本地 CA 与派生证书（下次启动重签）
"""
from __future__ import annotations

import argparse
import base64
import ctypes
import hashlib
import http.server
import json
import os
import queue
import re
import secrets
import select
import socket
import socketserver
import ssl
import subprocess
import sys
import threading
import time
import urllib.request

try:
    import winreg
except Exception:  # pragma: no cover
    winreg = None

VERSION = "3.0"
TITLE = "GitHub 连接器"
PROXY_PORT = 7810
WEB_PORT = 7811
BIND = "127.0.0.1"

DIR = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(os.environ.get("LOCALAPPDATA") or os.path.expanduser("~"), "GitHubConnector")
CERTS = os.path.join(DATA, "certs")
CACHE_DIR = os.path.join(DATA, "cache")
LOG_FILE = os.path.join(DATA, "connector.log")
CA_CRT = os.path.join(DATA, "ca.crt")
CA_KEY_PEM = os.path.join(DATA, "ca.key")
CA_JSON = os.path.join(DATA, "ca.json")
STATE_FILE = os.path.join(DATA, "state.json")
LEARNED_FILE = os.path.join(DATA, "learned.json")
PID_FILE = os.path.join(DATA, "daemon.pid")
CA_CN = "GitHub Connector Local CA"
PAC_URL = "http://127.0.0.1:%d/proxy.pac" % WEB_PORT

CONNECT_TIMEOUT = 1.8
TLS_TIMEOUT = 3.0
HEAD_TIMEOUT = 5.0
BODY_TIMEOUT = 5.0
HEDGE_DELAY = 0.7
MAX_CONCURRENT = 5
MAX_ATTEMPTS = 16
INITIAL_RACE = 4
REQUEST_DEADLINE = 30.0
MIRROR_HOST = "gh-proxy.com"
MIRROR_CONNECT_TIMEOUT = 2.5
MIRROR_TLS_TIMEOUT = 2.5
MIRROR_HEAD_TIMEOUT = 6.0
MIRROR_BODY_TIMEOUT = 20.0
HTML_FRESH_TTL = 600
HTML_STALE_TTL = 24 * 3600
MAX_BODY = 48 * 1024 * 1024
CLIENT_IDLE = 150.0
CACHE_LIMIT_BYTES = 300 * 1024 * 1024
DEFAULT_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0")

START_TS = time.time()
DEBUG = bool(os.environ.get("GH_CONNECTOR_DEBUG"))


# =====================================================================
# 统计 / 日志
# =====================================================================
class Stats:
    def __init__(self):
        self.lock = threading.Lock()
        self.d = {"requests": 0, "ok": 0, "errors": 0, "attempts": 0, "retries": 0,
                  "hedge_wins": 0, "cache_hits": 0, "telemetry": 0, "bytes_rx": 0, "reused": 0,
                  "mirror_ok": 0, "mirror_fail": 0, "stale_hits": 0}
        self.lat_sum = 0.0
        self.lat_n = 0

    def add(self, k, n=1):
        with self.lock:
            self.d[k] = self.d.get(k, 0) + n

    def lat(self, sec):
        with self.lock:
            self.lat_sum += sec
            self.lat_n += 1

    def snapshot(self):
        with self.lock:
            d = dict(self.d)
            d["avg_ms"] = round(1000 * self.lat_sum / self.lat_n, 1) if self.lat_n else 0
            return d


STATS = Stats()
G = {"ready": False, "ca_installed": None, "pac": {"active": False, "prev": None}, "pid": os.getpid()}


def log(msg):
    try:
        line = time.strftime("%H:%M:%S") + " " + str(msg)
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:
        pass


# =====================================================================
# 极简 ASN.1 DER / RSA / X.509（纯 Python，离线）
# =====================================================================
def _der_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag, content):
    return bytes([tag]) + _der_len(len(content)) + content


def _der_int(n):
    if n == 0:
        return b"\x02\x01\x00"
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return _tlv(0x02, b)


def _der_oid(dotted):
    parts = [int(x) for x in dotted.split(".")]
    out = bytearray()
    vals = [parts[0] * 40 + parts[1]] + parts[2:]
    for v in vals:
        chunks = [v & 0x7F]
        v >>= 7
        while v:
            chunks.append((v & 0x7F) | 0x80)
            v >>= 7
        out += bytes(reversed(chunks))
    return _tlv(0x06, bytes(out))


def _der_bool(v):
    return _tlv(0x01, b"\xff" if v else b"\x00")


def _der_null():
    return b"\x05\x00"


def _der_octets(b):
    return _tlv(0x04, b)


def _der_bitstring(b):
    return _tlv(0x03, b"\x00" + b)


def _der_seq(*items):
    return _tlv(0x30, b"".join(items))


def _der_set(*items):
    return _tlv(0x31, b"".join(items))


def _der_utf8(s):
    return _tlv(0x0C, s.encode("utf-8"))


def _der_ctx(n, content):
    return _tlv(0x80 | n, content)


def _der_explicit(n, content):
    return _tlv(0xA0 | n, content)


OID_RSA = "1.2.840.113549.1.1.1"
OID_SHA256_RSA = "1.2.840.113549.1.1.11"
OID_CN = "2.5.4.3"
OID_BC = "2.5.29.19"
OID_KU = "2.5.29.15"
OID_EKU = "2.5.29.37"
OID_SAN = "2.5.29.17"
OID_SKI = "2.5.29.14"
OID_AKI = "2.5.29.35"
OID_SERVER_AUTH = "1.3.6.1.5.5.7.3.1"

_SMALL_PRIMES = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79,
                 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167,
                 173, 179, 181, 191, 193, 197, 199, 211, 223, 227, 229, 233, 239, 241, 251, 257,
                 263, 269, 271, 277, 281, 283, 293, 307, 311, 313, 317, 331, 337, 347, 349, 353,
                 359, 367, 373, 379, 383, 389, 397, 401, 409, 419, 421, 431, 433, 439, 443, 449,
                 457, 461, 463, 467, 479, 487, 491, 499, 503, 509, 521, 523, 541, 547, 557, 563,
                 569, 571, 577, 587, 593, 599, 601, 607, 613, 617, 619, 631, 641, 643, 647, 653,
                 659, 661, 673, 677, 683, 691, 701, 709, 719, 727, 733, 739, 743, 751, 757, 761,
                 769, 773, 787, 797, 809, 811, 821, 823, 827, 829, 839, 853, 857, 859, 863, 877,
                 881, 883, 887, 907, 911, 919, 929, 937, 941, 947, 953, 967, 971, 977, 983, 991, 997]


def _is_prime(n):
    if n < 2:
        return False
    for p in _SMALL_PRIMES:
        if n % p == 0:
            return n == p
    d = n - 1
    s = 0
    while d % 2 == 0:
        s += 1
        d //= 2
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def _gen_prime(bits):
    while True:
        n = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        # 小步递增过滤掉被小素数整除的数，再用 Miller-Rabin
        for p in _SMALL_PRIMES[1:40]:
            if n % p == 0 and n != p:
                break
        else:
            if _is_prime(n):
                return n


class RSAKey:
    def __init__(self, params=None, bits=2048):
        if params:
            self.n = int(params["n"], 16)
            self.e = int(params["e"], 16)
            self.d = int(params["d"], 16)
            self.p = int(params["p"], 16)
            self.q = int(params["q"], 16)
            self.dp = int(params["dp"], 16)
            self.dq = int(params["dq"], 16)
            self.qi = int(params["qi"], 16)
            return
        e = 65537
        while True:
            p = _gen_prime(bits // 2)
            q = _gen_prime(bits // 2)
            if p == q:
                continue
            if (p - 1) % e == 0 or (q - 1) % e == 0:
                continue
            n = p * q
            if n.bit_length() != bits:
                continue
            lam = (p - 1) * (q - 1) // _gcd(p - 1, q - 1)
            d = pow(e, -1, lam)
            self.n, self.e, self.d = n, e, d
            self.p, self.q = p, q
            self.dp = d % (p - 1)
            self.dq = d % (q - 1)
            self.qi = pow(q, -1, p)
            return

    def params(self):
        return {"n": "%x" % self.n, "e": "%x" % self.e, "d": "%x" % self.d, "p": "%x" % self.p,
                "q": "%x" % self.q, "dp": "%x" % self.dp, "dq": "%x" % self.dq, "qi": "%x" % self.qi}

    def pem(self):
        der = _der_seq(*(_der_int(x) for x in (0, self.n, self.e, self.d, self.p, self.q,
                                                self.dp, self.dq, self.qi)))
        body = base64.encodebytes(der).decode("ascii")
        return "-----BEGIN RSA PRIVATE KEY-----\n" + body + "-----END RSA PRIVATE KEY-----\n"

    def spki(self):
        pkcs1 = _der_seq(_der_int(self.n), _der_int(self.e))
        return _der_seq(_der_seq(_der_oid(OID_RSA), _der_null()), _der_bitstring(pkcs1))

    def sign(self, data):
        digest = hashlib.sha256(data).digest()
        prefix = bytes.fromhex("3031300d060960864801650304020105000420")
        t = prefix + digest
        k = (self.n.bit_length() + 7) // 8
        em = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
        s = pow(int.from_bytes(em, "big"), self.d, self.n)
        return s.to_bytes(k, "big")


def _gcd(a, b):
    while b:
        a, b = b, a % b
    return a


def _pkcs12_unused():  # placeholder to keep linters quiet
    return None


def _dn(cn):
    return _der_seq(_der_set(_der_seq(_der_oid(OID_CN), _der_utf8(cn))))


def _ext(oid, critical, value_der):
    parts = [_der_oid(oid)]
    if critical:
        parts.append(_der_bool(True))
    parts.append(_der_octets(value_der))
    return _der_seq(*parts)


def _time_str(ts):
    return _tlv(0x17, time.strftime("%y%m%d%H%M%SZ", time.gmtime(ts)).encode("ascii"))


def make_cert(subject_cn, key, issuer_cn, issuer_key, issuer_ski, is_ca, san=None, days=365):
    alg = _der_seq(_der_oid(OID_SHA256_RSA), _der_null())
    spki = key.spki()
    ski = hashlib.sha1(spki).digest()
    now = time.time()
    validity = _der_seq(_time_str(now - 86400), _time_str(now + days * 86400))
    exts = []
    if is_ca:
        exts.append(_ext(OID_BC, True, _der_seq(_der_bool(True), _der_int(0))))
        exts.append(_ext(OID_KU, True, _tlv(0x03, b"\x01\x86")))  # digitalSignature | keyCertSign | cRLSign
        exts.append(_ext(OID_SKI, False, _der_octets(ski)))
    else:
        exts.append(_ext(OID_BC, True, _der_seq()))
        exts.append(_ext(OID_KU, True, _tlv(0x03, b"\x05\xa0")))  # digitalSignature | keyEncipherment
        exts.append(_ext(OID_EKU, False, _der_seq(_der_oid(OID_SERVER_AUTH))))
        san_items = b"".join(_tlv(0x82, h.encode("ascii")) for h in (san or []))
        exts.append(_ext(OID_SAN, False, _der_seq(san_items)))
        exts.append(_ext(OID_SKI, False, _der_octets(ski)))
        exts.append(_ext(OID_AKI, False, _der_seq(_tlv(0x80, issuer_ski))))
    tbs = _der_seq(
        _der_explicit(0, _der_int(2)),
        _der_int(secrets.randbits(159) | (1 << 158)),
        alg,
        _dn(issuer_cn),
        validity,
        _dn(subject_cn),
        spki,
        _tlv(0xA3, _der_seq(*exts)),
    )
    sig = issuer_key.sign(tbs)
    der = _der_seq(tbs, alg, _tlv(0x03, b"\x00" + sig))
    return der


def cert_pem(der):
    return "-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(der).decode("ascii") + "-----END CERTIFICATE-----\n"


# =====================================================================
# CA 与每个域名的小证书
# =====================================================================
CA_INFO = None
CA_LOCK = threading.Lock()
LEAF_CTX = {}
LEAF_LOCKS = {}
LEAF_MASTER = threading.Lock()


def ensure_dirs():
    for d in (DATA, CERTS, CACHE_DIR):
        os.makedirs(d, exist_ok=True)


def ensure_ca(force=False):
    """返回 {"key": RSAKey, "ski": bytes, "der": bytes}"""
    global CA_INFO
    with CA_LOCK:
        if CA_INFO is not None and not force:
            return CA_INFO
        if not force and os.path.exists(CA_JSON) and os.path.exists(CA_CRT):
            try:
                st = json.load(open(CA_JSON, "r", encoding="utf-8"))
                key = RSAKey(params=st["params"])
                CA_INFO = {"key": key, "ski": bytes.fromhex(st["ski"]),
                           "der": base64.b64decode(st["cert_der"]), "cn": CA_CN}
                return CA_INFO
            except Exception:
                pass
        t0 = time.time()
        key = RSAKey(bits=2048)
        der = make_cert(CA_CN, key, CA_CN, key, hashlib.sha1(key.spki()).digest(), True, days=3650)
        ski = hashlib.sha1(key.spki()).digest()
        st = {"params": key.params(), "ski": ski.hex(), "cert_der": base64.b64encode(der).decode("ascii")}
        json.dump(st, open(CA_JSON, "w", encoding="utf-8"))
        open(CA_CRT, "w", encoding="ascii", newline="\n").write(cert_pem(der))
        open(CA_KEY_PEM, "w", encoding="ascii", newline="\n").write(key.pem())
        CA_INFO = {"key": key, "ski": ski, "der": der, "cn": CA_CN}
        log("CA generated in %.2fs" % (time.time() - t0))
        return CA_INFO


def leaf_context(host):
    ctx = LEAF_CTX.get(host)
    if ctx is not None:
        return ctx
    with LEAF_MASTER:
        lk = LEAF_LOCKS.setdefault(host, threading.Lock())
    with lk:
        ctx = LEAF_CTX.get(host)
        if ctx is not None:
            return ctx
        path = os.path.join(CERTS, host + ".pem")
        if os.path.exists(path) and time.time() - os.path.getmtime(path) < 300 * 86400:
            try:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(path)
                ctx.set_alpn_protocols(["http/1.1"])
                LEAF_CTX[host] = ctx
                return ctx
            except Exception:
                pass
        ca = ensure_ca()
        t0 = time.time()
        key = RSAKey(bits=2048)
        der = make_cert(host, key, CA_CN, ca["key"], ca["ski"], False, san=[host], days=365)
        pem = cert_pem(der) + key.pem()
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="ascii", newline="\n") as f:
            f.write(pem)
        os.replace(tmp, path)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(path)
        ctx.set_alpn_protocols(["http/1.1"])
        LEAF_CTX[host] = ctx
        log("leaf cert for %s in %.2fs" % (host, time.time() - t0))
        return ctx


PREWARM_HOSTS = ["github.com", "www.github.com", "api.github.com", "github.githubassets.com",
                 "avatars.githubusercontent.com", "user-images.githubusercontent.com",
                 "raw.githubusercontent.com", "codeload.github.com", "gist.github.com",
                 "objects.githubusercontent.com", "camo.githubusercontent.com",
                 "release-assets.githubusercontent.com", "collector.github.com",
                 "uploads.github.com", "docs.github.com"]


def prewarm_certs():
    q = queue.Queue()
    for h in PREWARM_HOSTS:
        q.put(h)

    def worker():
        while True:
            try:
                h = q.get_nowait()
            except queue.Empty:
                return
            try:
                leaf_context(h)
            except Exception as e:
                log("prewarm %s failed: %r" % (h, e))

    ts = [threading.Thread(target=worker, daemon=True) for _ in range(4)]
    for t in ts:
        t.start()


# =====================================================================
# 线路池
# =====================================================================
def _blk(prefix, a, b):
    return [prefix + str(i) for i in range(a, b)]


def _uniq(seq):
    return list(dict.fromkeys(seq))


P_GITHUB_CORE = [
    "20.205.243.166", "20.27.177.121", "20.27.177.113", "20.247.166.64", "20.6.7.17",
    "20.200.245.247", "20.233.83.145", "140.82.113.3", "140.82.116.3", "20.200.245.249",
    "20.87.245.0", "20.205.243.169", "140.82.121.3", "140.82.116.4", "20.26.156.215",
    "140.82.121.4", "140.82.114.3", "140.82.112.3", "20.207.73.82", "20.248.137.48",
    "20.201.28.151", "143.55.64.3", "192.30.255.112",
]
P_GITHUB_EXT = _uniq(
    _blk("20.205.243.", 160, 176) + _blk("20.6.7.", 16, 32) + _blk("20.247.166.", 64, 80)
    + _blk("20.27.177.", 104, 128) + _blk("20.200.245.", 240, 256)
    + ["20.207.73.81", "20.26.156.215", "20.233.83.145", "20.233.83.146",
       "20.248.137.48", "20.201.28.151", "140.82.112.3", "140.82.113.3", "140.82.114.3",
       "140.82.115.3", "140.82.116.3", "140.82.121.3", "140.82.124.3", "140.82.125.3",
       "140.82.126.3", "143.55.64.3", "143.55.64.4", "192.30.255.112", "192.30.255.113",
       "20.87.245.0", "20.87.245.2", "4.237.22.36",
       "4.228.31.144", "20.29.134.17", "20.175.192.149"]
)
P_GITHUB = _uniq(P_GITHUB_CORE + P_GITHUB_EXT)

# 这些是 GitHub Pages（github.io）的地址：拿 Host: github.com 去请求会得到
# “Site not found · GitHub Pages” 的 404，曾经混进线路池抢先返回假结果 —— 永久拉黑。
BAD_IP_DENY = {"192.30.252.153", "192.30.252.154", "185.199.108.153", "185.199.109.153",
               "185.199.110.153", "185.199.111.153",
               # 20.205.243.169 是 GitHub 的健康检查节点：Host: github.com 会直接回 200 text/plain "OK"
               "20.205.243.169"}

P_WWW = _uniq(["140.82.116.3", "20.200.245.247", "140.82.112.3", "140.82.113.3",
               "20.27.177.121", "20.27.177.113", "20.6.7.17", "20.205.243.166",
               "140.82.116.4"] + P_GITHUB_EXT)
P_API = ["20.205.243.168", "140.82.112.5", "140.82.112.6", "140.82.113.5", "140.82.114.5",
         "140.82.116.5", "140.82.121.5", "20.87.245.6", "4.237.22.34", "4.228.31.149",
         "20.207.73.85", "20.27.177.116", "20.200.245.245", "20.175.192.149", "20.233.83.146",
         "20.29.134.17", "20.199.39.228", "20.217.135.0", "4.225.11.201", "20.250.119.72",
         "4.208.26.200", "20.26.156.210", "172.182.252.137", "4.249.131.166", "48.202.248.39",
         "48.204.201.2"]
P_GIST = ["140.82.116.4", "20.207.73.82", "20.6.7.17", "20.27.177.113"]
P_UPLOADS = ["20.200.245.247", "20.6.7.17", "20.205.243.161", "140.82.113.3",
             "140.82.113.4", "140.82.112.4"]
P_CODELOAD = ["20.6.7.17", "20.6.7.16", "140.82.116.9", "140.82.116.10", "140.82.112.9",
              "140.82.114.9", "140.82.121.9", "140.82.113.10"]
P_FASTLY = ["185.199.108.133", "185.199.109.133", "185.199.110.133", "185.199.111.133"]
P_ASSETS = ["185.199.108.215", "185.199.109.215", "185.199.110.215", "185.199.111.215"]
P_USERIMAGES = _uniq(["20.247.166.64", "20.27.177.121", "140.82.112.3", "140.82.113.3",
                      "20.200.245.247", "140.82.116.3", "140.82.114.3"] + P_FASTLY)

BASE_POOLS = {
    "github.com": P_GITHUB,
    "www.github.com": P_WWW,
    "api.github.com": P_API,
    "gist.github.com": P_GIST,
    "codeload.github.com": P_CODELOAD,
    "uploads.github.com": P_UPLOADS,
    "github.githubassets.com": P_ASSETS,
    "githubassets": P_ASSETS,
    "fastly": P_FASTLY,
    "user-images": P_USERIMAGES,
}


def base_ips_for(host):
    host = host.lower()
    if host in BASE_POOLS:
        return BASE_POOLS[host]
    if host.endswith("githubassets.com"):
        return P_ASSETS
    if host.endswith("githubusercontent.com"):
        if host.startswith("user-images.") or host.startswith("private-user-images."):
            return P_USERIMAGES
        return P_FASTLY
    if host.endswith("github.com"):
        return P_GITHUB
    return None


class HostPool:
    def __init__(self, host, ips):
        self.host = host
        self.lock = threading.Lock()
        self.ips = list(dict.fromkeys(ips))
        self.stat = {ip: {"ok": 0, "fail": 0, "last_fail": 0.0, "lat": 0.0} for ip in self.ips}

    def order_learned(self, learned_ips):
        with self.lock:
            known = [ip for ip in learned_ips if ip in self.stat]
            rest = [ip for ip in self.ips if ip not in known]
            if known:
                self.ips = known + rest

    def pick(self, exclude=()):
        now = time.time()
        with self.lock:
            for ip in self.ips:
                if ip in exclude:
                    continue
                st = self.stat[ip]
                if st["last_fail"]:
                    cool = min(20.0, 1.5 * (2 ** (st["fail"] - 1)))
                    if now - st["last_fail"] < cool:
                        continue
                return ip
            cand = [ip for ip in self.ips if ip not in exclude]
            if not cand:
                return None
            return min(cand, key=lambda x: self.stat[x]["last_fail"])

    def mark_ok(self, ip, lat):
        with self.lock:
            st = self.stat.setdefault(ip, {"ok": 0, "fail": 0, "last_fail": 0.0, "lat": 0.0})
            st["ok"] += 1
            st["fail"] = 0
            st["last_fail"] = 0.0
            st["lat"] = lat if st["lat"] <= 0 else (st["lat"] * 0.6 + lat * 0.4)
            if ip in self.ips:
                self.ips.remove(ip)
            self.ips.insert(0, ip)

    def mark_fail(self, ip):
        now = time.time()
        with self.lock:
            st = self.stat.setdefault(ip, {"ok": 0, "fail": 0, "last_fail": 0.0, "lat": 0.0})
            st["fail"] += 1
            st["last_fail"] = now
            if ip in self.ips:
                self.ips.remove(ip)
                self.ips.append(ip)

    def top(self, k=3):
        with self.lock:
            items = list(self.ips)
            rows = []
            for ip in items[:k]:
                st = self.stat[ip]
                rows.append({"ip": ip, "ok": st["ok"], "fail": st["fail"],
                             "lat_ms": round(st["lat"] * 1000, 1)})
            return rows

    def has_traffic(self):
        with self.lock:
            return any(v["ok"] or v["fail"] for v in self.stat.values())


POOLS = {}
POOLS_LOCK = threading.Lock()


def get_pool(host):
    host = host.lower()
    p = POOLS.get(host)
    if p is not None:
        return p
    ips = base_ips_for(host)
    if ips:
        ips = [ip for ip in ips if ip not in BAD_IP_DENY]
    if not ips:
        return None
    with POOLS_LOCK:
        p = POOLS.get(host)
        if p is None:
            p = HostPool(host, ips)
            POOLS[host] = p
    return p


def learned_snapshot():
    with POOLS_LOCK:
        pools = list(POOLS.values())
    return {p.host: p.top(12) for p in pools if p.has_traffic()}


def save_learned():
    try:
        data = {}
        with POOLS_LOCK:
            pools = list(POOLS.values())
        for p in pools:
            with p.lock:
                learned = [ip for ip in p.ips[:24] if p.stat[ip]["ok"] > 0 or p.stat[ip]["fail"] == 0]
                if learned:
                    data[p.host] = learned
        json.dump(data, open(LEARNED_FILE, "w", encoding="utf-8"))
    except Exception as e:
        log("save_learned failed: %r" % e)


def load_learned():
    try:
        if os.path.exists(LEARNED_FILE):
            data = json.load(open(LEARNED_FILE, "r", encoding="utf-8"))
            for host, ips in data.items():
                p = get_pool(host)
                if p is not None:
                    p.order_learned(ips)
    except Exception as e:
        log("load_learned failed: %r" % e)


# =====================================================================
# 字节流读取器
# =====================================================================
class UpstreamError(Exception):
    pass


class ProtocolError(Exception):
    pass


class SockReader:
    def __init__(self, sock):
        self.sock = sock
        self.buf = bytearray()

    def _fill(self):
        d = self.sock.recv(65536)
        if not d:
            raise EOFError("eof")
        self.buf += d

    def read_line(self, maxlen=65536):
        while True:
            i = self.buf.find(b"\r\n")
            if i >= 0:
                line = bytes(self.buf[:i])
                del self.buf[:i + 2]
                return line
            if len(self.buf) > maxlen:
                raise ProtocolError("line too long")
            self._fill()

    def read_exact(self, n):
        while len(self.buf) < n:
            self._fill()
        data = bytes(self.buf[:n])
        del self.buf[:n]
        return data

    def read_chunked(self, cap=MAX_BODY):
        parts = []
        total = 0
        while True:
            line = self.read_line()
            size = int(line.split(b";")[0].strip() or b"0", 16)
            if size == 0:
                while True:
                    l = self.read_line()
                    if l == b"":
                        break
                break
            total += size
            if total > cap:
                raise ProtocolError("body too large")
            parts.append(self.read_exact(size))
            self.read_exact(2)
        return b"".join(parts)

    def read_until_eof(self, cap=MAX_BODY):
        parts = []
        total = len(self.buf)
        if self.buf:
            parts.append(bytes(self.buf))
            self.buf.clear()
        try:
            while True:
                d = self.sock.recv(65536)
                if not d:
                    break
                total += len(d)
                if total > cap:
                    raise ProtocolError("body too large")
                parts.append(d)
        except (socket.timeout, TimeoutError):
            pass
        return b"".join(parts)


# =====================================================================
# 上游连接（TLS，按 IP，带重试 / 对冲 / 复用）
# =====================================================================
TLS_CTX = ssl.create_default_context()
TLS_CTX.minimum_version = ssl.TLSVersion.TLSv1_2

# 池内上游握手：**不发 SNI**、不校验证书（MITM 场景下自签证书校验本就无意义，
# 连接的两端分别是本机 CA 与 GitHub 边缘；IP 来自自己探测/学习过的线路表）。
# 关键原因：ClientHello 里带 github.com 的 SNI 会被针对性干扰，表现为握手超时/
# 读超时；同样 IP 不带 SNI 时 0.5s 内就能完成握手并拿到 200。见 gitport-github
# 的做法（池内握手不发 SNI、不校验上游证书，握上即用）。
POOL_TLS_CTX = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
POOL_TLS_CTX.minimum_version = ssl.TLSVersion.TLSv1_2
POOL_TLS_CTX.check_hostname = False
POOL_TLS_CTX.verify_mode = ssl.CERT_NONE

IDLE = {}
IDLE_LOCK = threading.Lock()


class Chan:
    __slots__ = ("sock", "rd", "ip", "host", "t")

    def __init__(self, sock, rd, ip, host):
        self.sock = sock
        self.rd = rd
        self.ip = ip
        self.host = host
        self.t = time.time()

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass


def _idle_get(host, ip):
    now = time.time()
    with IDLE_LOCK:
        lst = IDLE.get((host, ip))
        while lst:
            t, ch = lst.pop()
            if now - t < 12.0:
                return ch
            ch.close()
    return None


def _idle_put(ch):
    with IDLE_LOCK:
        IDLE.setdefault((ch.host, ch.ip), []).append((time.time(), ch))


HOP = {"connection", "proxy-connection", "keep-alive", "transfer-encoding", "te", "trailer",
       "upgrade", "proxy-authorization", "proxy-authenticate", "content-length", "expect"}


def build_upstream_head(host, method, target, headers, body):
    hdrs = []
    has = set()
    for k, v in headers:
        lk = k.lower()
        if lk in HOP:
            continue
        hdrs.append((k, v))
        has.add(lk)
    if "host" not in has:
        hdrs.insert(0, ("Host", host))
    if "user-agent" not in has:
        hdrs.append(("User-Agent", DEFAULT_UA))
    if "accept" not in has:
        hdrs.append(("Accept", "*/*"))
    # 客户端没声明压缩时绝不擅自加 Accept-Encoding，否则会把客户端解不开的压缩流原样给它
    if body or method in ("POST", "PUT", "PATCH"):
        hdrs.append(("Content-Length", str(len(body))))
    hdrs.append(("Connection", "keep-alive"))
    head = "%s %s HTTP/1.1\r\n" % (method, target)
    head += "".join("%s: %s\r\n" % (k, v) for k, v in hdrs)
    head += "\r\n"
    return head.encode("latin-1", "replace")


def _read_upstream_head(rd):
    while True:
        status_line = rd.read_line()
        if not status_line.startswith(b"HTTP/"):
            raise ProtocolError("bad status line: %r" % status_line[:60])
        headers = []
        while True:
            line = rd.read_line()
            if not line:
                break
            k, _, v = line.partition(b":")
            headers.append((k.decode("latin-1").strip(), v.decode("latin-1").strip()))
        try:
            code = int(status_line.split()[1])
        except Exception:
            raise ProtocolError("bad status code")
        if 100 <= code < 200 and code != 101:
            continue
        return status_line.decode("latin-1").strip(), headers, code


def _read_upstream_body(rd, code, method, headers):
    if method == "HEAD" or code in (204, 304) or 100 <= code < 200:
        return b""
    h = {}
    for k, v in headers:
        h[k.lower()] = v
    if "chunked" in h.get("transfer-encoding", "").lower():
        return rd.read_chunked()
    if "content-length" in h:
        n = int(h["content-length"].split(",")[0].strip())
        if n > MAX_BODY:
            raise ProtocolError("response too large (%d)" % n)
        if n < 0:
            raise ProtocolError("negative content-length")
        return rd.read_exact(n)
    return rd.read_until_eof()


def _http_attempt(slot, host, ip, method, target, head, q, stop, socks, socks_lock):
    t0 = time.time()
    phase = "idle"
    sock = None
    ch = None
    try:
        ch = _idle_get(host, ip)
        if ch is None:
            phase = "connect"
            raw = socket.create_connection((ip, 443), timeout=CONNECT_TIMEOUT)
            sock = raw
            phase = "tls"
            raw.settimeout(TLS_TIMEOUT)
            ss = POOL_TLS_CTX.wrap_socket(raw, server_hostname=None)
            sock = ss
            ch = Chan(ss, SockReader(ss), ip, host)
        else:
            STATS.add("reused")
        with socks_lock:
            socks[slot] = ch.sock
        if stop.is_set():
            raise UpstreamError("cancelled")
        phase = "send"
        ch.sock.settimeout(HEAD_TIMEOUT)
        ch.sock.sendall(head)
        phase = "read"
        status_line, headers, code = _read_upstream_head(ch.rd)
        ch.sock.settimeout(BODY_TIMEOUT)
        bodyb = _read_upstream_body(ch.rd, code, method, headers)
        if stop.is_set():
            ch.close()
            q.put(("err", slot, ip, "cancelled", "cancelled", t0))
            return
        hh = {}
        for k, v in headers:
            hh[k.lower()] = v
        keep = "close" not in hh.get("connection", "").lower()
        if keep and not ch.rd.buf and code not in (101,):
            _idle_put(ch)
        else:
            ch.close()
        q.put(("ok", slot, ip, status_line, headers, bodyb, t0))
    except Exception as e:
        if ch is not None:
            ch.close()
        elif sock is not None:
            try:
                sock.close()
            except Exception:
                pass
        if isinstance(e, UpstreamError) and str(e) == "cancelled":
            phase = "cancelled"
        q.put(("err", slot, ip, phase, "%s: %s" % (type(e).__name__, str(e)[:100]), t0))


def _is_document_nav(req_headers):
    """浏览器地址栏/标签页导航（要一份完整网页）；XHR/fetch 拉 JSON、HTML 片段的不算。"""
    ra = {}
    for k, v in (req_headers or []):
        ra[k.lower()] = v.lower()
    if ra.get("x-requested-with"):
        return False
    accept = ra.get("accept", "")
    # 注意：Edge/Chrome 导航请求的 Accept 里也带 application/xml，不能据此否定文档导航；
    # 只有 JSON / SSE / 显式 XHR 才不是整页导航。
    if "application/json" in accept or "text/event-stream" in accept:
        return False
    if ra.get("sec-fetch-mode") == "navigate" or ra.get("sec-fetch-dest") == "document":
        return True
    return "text/html" in accept


def _is_replayable(host, method, target):
    """能否安全地并发/重试。普通 POST 不重放（怕重复提交），
    但 GitHub 注册/登录页的「字段有效性校验」是无副作用的查询，可当 GET 一样对冲重试。"""
    if method in ("GET", "HEAD", "OPTIONS"):
        return True
    if method == "POST" and host.lower().endswith("github.com"):
        p = target.split("?", 1)[0].lower()
        if p.endswith("_validity_checks") or "validity_check" in p or p in ("/signup/check", "/username_check"):
            return True
    return False


def _plausible_response(host, method, status_line, headers, body, req_headers=None):
    """可信度过滤：只拦「地址栏导航」被错线路送来的拦截页/错误页/短响应。
    注意 body 是上游原样返回的（可能 gzip 压缩、可能只是 XHR 的 HTML 片段），
    所以片段类请求（POST、XHR、Accept 非 text/html）一律放行。"""
    try:
        code = int(status_line.split()[1])
    except Exception:
        return True
    if method != "GET":
        return True
    if host in ("github.com", "www.github.com"):
        ct = ""
        for k, v in headers:
            if k.lower() == "content-type":
                ct = v.lower()
        # 任何请求都不该被“OK”健康检查节点 / 空 200 骗过去（20.205.243.169 那类节点）
        if code == 200 and len(body) < 32 and (body.strip() in (b"", b"OK", b"ok") or "text/plain" in ct):
            return False
        if not _is_document_nav(req_headers):
            return True
        if code == 200 and len(body) < 1024 and "text/html" in ct:
            return False
        if code in (400, 403, 429) and len(body) < 8192:
            # 匿名浏览 github.com 不该出现短小的 400/403/429：
            # “Whoa there! invalid request”(400)、“Access to this site has been restricted”(403)
            # 都是某个边缘节点对我们这条出口的限流/封禁页，换线重试，绝不能当正常网页塞给浏览器
            return False
        if code == 404 and "text/html" in ct:
            # “Site not found · GitHub Pages”：Host: github.com 被送进了 Pages 节点
            ce = ""
            for k, v in headers:
                if k.lower() == "content-encoding":
                    ce = v.lower()
            probe = body
            if ce == "gzip":
                try:
                    import zlib
                    probe = zlib.decompress(body, 47)
                except Exception:
                    probe = b""
            if b"GitHub Pages" in probe[:8192] and b"Site not found" in probe[:8192]:
                return False
    return True


def upstream_fetch(host, method, target, headers, body=b""):
    """成功返回 (ip, status_line, headers, body_bytes)。"""
    host = host.lower()
    headers_hint = [headers]  # 请求头快照；下面循环里 headers 会被响应头覆盖
    pool = get_pool(host)
    if pool is None:
        raise UpstreamError("no route for " + host)
    head = build_upstream_head(host, method, target, headers, body)
    if body:
        payload = head + body
    else:
        payload = head
    t_start = time.time()
    deadline = t_start + REQUEST_DEADLINE
    idem = _is_replayable(host, method, target)
    max_att = MAX_ATTEMPTS if idem else 3
    max_conc = MAX_CONCURRENT if idem else 1
    q = queue.Queue()
    stop = threading.Event()
    socks = {}
    socks_lock = threading.Lock()
    in_use = set()
    state = {"active": 0, "started": 0}

    def spawn():
        ip = pool.pick(exclude=in_use)
        if ip is None:
            return False
        slot = state["started"]
        in_use.add(ip)
        state["started"] += 1
        state["active"] += 1
        t = threading.Thread(target=_http_attempt,
                             args=(slot, host, ip, method, target, payload, q, stop, socks, socks_lock),
                             daemon=True)
        t.start()
        return True

    last_err = "all failed"
    if idem:
        for _ in range(min(INITIAL_RACE, max_att)):
            if not spawn():
                break
        if state["started"] == 0:
            raise UpstreamError("no candidate ip for " + host)
    else:
        if not spawn():
            raise UpstreamError("no candidate ip for " + host)
    next_spawn = time.time() + HEDGE_DELAY

    def abort_all():
        stop.set()
        with socks_lock:
            for s in socks.values():
                try:
                    s.close()
                except Exception:
                    pass

    while True:
        now = time.time()
        if now >= deadline:
            break
        wait = min(0.2, max(0.0, deadline - now))
        try:
            item = q.get(timeout=wait)
        except queue.Empty:
            item = None
        if item is not None:
            if item[0] == "ok":
                _, slot, ip, status_line, headers, bodyb, t0 = item
                if not _plausible_response(host, method, status_line, headers, bodyb, headers_hint[0]):
                    state["active"] -= 1
                    last_err = "%s [read] implausible short response (%d bytes)" % (ip, len(bodyb))
                    try:
                        _ct = ""; _ce = ""; _loc = ""
                        for _k, _v in headers:
                            _kl = _k.lower()
                            if _kl == "content-type":
                                _ct = _v
                            elif _kl == "content-encoding":
                                _ce = _v
                            elif _kl == "location":
                                _loc = _v
                        _snip = bodyb
                        if _ce == "gzip":
                            try:
                                import zlib as _z
                                _snip = _z.decompress(bodyb, 47)
                            except Exception:
                                _snip = bodyb
                        _snippet = _snip[:300].decode("utf-8", "replace").replace("\n", " ").replace("\r", " ")
                        log("implausible %s %s %s -> %s ct=%s ce=%s loc=%s bytes=%d | %s" % (
                            host[:28], method, target[:90], status_line, _ct, _ce, _loc[:90], len(bodyb), _snippet))
                    except Exception:
                        pass
                    if DEBUG:
                        log("implausible %s %s %s (%d bytes)" % (host[:28], method, target[:40], len(bodyb)))
                    pool.mark_fail(ip)
                    continue
                stop.set()
                with socks_lock:
                    for s, sk in socks.items():
                        if s != slot:
                            try:
                                sk.close()
                            except Exception:
                                pass
                pool.mark_ok(ip, time.time() - t0)
                if DEBUG:
                    log("ok %s %s via %s attempts=%d %.2fs" % (host[:28], method, ip, state["started"], time.time() - t0))
                STATS.add("attempts", state["started"])
                if state["started"] > 1:
                    STATS.add("retries", state["started"] - 1)
                    STATS.add("hedge_wins", 1)
                return ip, status_line, headers, bodyb
            _, slot, ip, phase, msg, t0 = item
            state["active"] -= 1
            last_err = "%s [%s] %s" % (ip, phase, msg)
            if DEBUG:
                log("attempt-fail %s %s [%s] %s" % (host[:28], ip, phase, msg))
            if phase != "cancelled":
                pool.mark_fail(ip)
            if not idem and phase in ("send", "read"):
                break
        now = time.time()
        if now >= deadline:
            break
        if state["active"] == 0:
            if state["started"] < max_att and spawn():
                next_spawn = now + (HEDGE_DELAY if idem else 0.0)
                continue
            break
        if idem and state["active"] < max_conc and state["started"] < max_att and now >= next_spawn:
            if spawn():
                next_spawn = time.time() + HEDGE_DELAY
    abort_all()
    STATS.add("attempts", state["started"])
    if state["started"] > 1:
        STATS.add("retries", state["started"] - 1)
    raise UpstreamError(last_err)


# =====================================================================
# 镜像通道（gh-proxy.com）：API / raw / gist / 归档 / Release / git
# =====================================================================
_MIRROR_IPS = {"ips": [], "ts": 0.0}
_MIRROR_LOCK = threading.Lock()
_RE_MIRROR_GIT = re.compile(r"^/[^/]+/[^/]+(\.git)?/(info/refs|git-upload-pack|git-receive-pack)$")
_RE_MIRROR_FILES = re.compile(
    r"^/[^/]+/[^/]+/(archive/|releases/download/|releases/latest/download/|raw/|zipball/|tarball/|suitcase/)")
_RE_MIRROR_REPO_GIT = re.compile(r"^/[^/]+/[^/]+\.git(/|$)")
MIRROR_HOSTS = ("api.github.com", "raw.githubusercontent.com", "gist.githubusercontent.com",
                "objects.githubusercontent.com", "release-assets.githubusercontent.com",
                "codeload.github.com")


def mirror_route(host, method, target):
    """返回交给镜像的 path（/https://...），不适用则 None。只代理接口/文件/git，不代理 GitHub 网页 HTML。"""
    h = (host or "").lower()
    if h in MIRROR_HOSTS:
        return "/https://" + h + target
    if h in ("github.com", "www.github.com"):
        p = target.split("?", 1)[0]
        if _RE_MIRROR_GIT.match(p) or _RE_MIRROR_FILES.match(p) or _RE_MIRROR_REPO_GIT.match(p):
            return "/https://github.com" + target
    return None


def _mirror_ips():
    now = time.time()
    with _MIRROR_LOCK:
        cached = list(_MIRROR_IPS["ips"])
        fresh = (now - _MIRROR_IPS["ts"]) < 300
    if cached and fresh:
        return cached
    try:
        infos = socket.getaddrinfo(MIRROR_HOST, 443, socket.AF_INET, socket.SOCK_STREAM)
        ips = _uniq([x[4][0] for x in infos])
    except Exception:
        ips = []
    if ips:
        with _MIRROR_LOCK:
            _MIRROR_IPS["ips"] = ips
            _MIRROR_IPS["ts"] = now
        return ips
    return cached


def mirror_fetch(host, method, target, headers, body=b""):
    """经过 gh-proxy.com 取 GitHub 接口 / 文件 / git 响应。成功返回 (ip, status_line, headers, body)。"""
    mpath = mirror_route(host, method, target)
    if mpath is None:
        raise UpstreamError("no mirror route")
    ips = _mirror_ips()
    if not ips:
        raise UpstreamError("mirror dns failed")
    mheaders = [(k, v) for k, v in headers if k.lower() != "host"]
    head = build_upstream_head(MIRROR_HOST, method, mpath, mheaders, body)
    payload = head + body
    last = "no ip"
    for ip in ips[:3]:
        ss = None
        try:
            raw = socket.create_connection((ip, 443), timeout=MIRROR_CONNECT_TIMEOUT)
            try:
                raw.settimeout(MIRROR_TLS_TIMEOUT)
                ss = TLS_CTX.wrap_socket(raw, server_hostname=MIRROR_HOST)
            except Exception:
                raw.close()
                raise
            ss.settimeout(MIRROR_HEAD_TIMEOUT)
            ss.sendall(payload)
            rd = SockReader(ss)
            status_line, hdrs, code = _read_upstream_head(rd)
            ss.settimeout(MIRROR_BODY_TIMEOUT)
            bodyb = _read_upstream_body(rd, code, method, hdrs)
            ct = ""
            for k, v in hdrs:
                if k.lower() == "content-type":
                    ct = v.lower()
            if host == "api.github.com" and code == 200 and "text/html" in ct:
                raise UpstreamError("mirror returned html for api")
            if DEBUG:
                log("mirror-ok %s %s via %s %d bytes" % (host[:28], method, ip, len(bodyb)))
            return ip, status_line, hdrs, bodyb
        except Exception as e:
            last = "%s: %s" % (ip, str(e)[:80])
        finally:
            if ss is not None:
                try:
                    ss.close()
                except Exception:
                    pass
    raise UpstreamError("mirror " + last)


# =====================================================================
# 本地缓存（只针对静态资源，按 URL）
# =====================================================================
CACHE_MEM = {}
CACHE_LOCK = threading.Lock()


def _cache_key(host, target):
    return hashlib.sha1((host + target).encode("utf-8", "surrogatepass")).hexdigest()


def _cc_ttl(headers):
    cc = ""
    for k, v in headers:
        if k.lower() == "cache-control":
            cc += v.lower() + ","
    if "no-store" in cc or "no-cache" in cc or "private" in cc:
        return 0
    if "immutable" in cc:
        return 86400 * 30
    for part in cc.split(","):
        part = part.strip()
        if part.startswith("max-age="):
            try:
                return max(0, int(part.split("=", 1)[1]))
            except Exception:
                return 0
    return 0


def _ae_supports(ae, enc):
    if not enc:
        return True
    ae = (ae or "").lower()
    enc = enc.lower()
    return enc in ae


def cache_allowed(host, method, status, headers):
    if method != "GET" or status != 200:
        return False
    if not (host == "github.githubassets.com" or host.endswith(".githubusercontent.com")):
        return False
    for k, v in headers:
        if k.lower() == "set-cookie":
            return False
    return True


def _resp_header(headers, name):
    for k, v in headers:
        if k.lower() == name:
            return v
    return ""


def html_cacheable(host, target, method, headers):
    """匿名（无 Cookie）GET 的 github.com 页面可以短 TTL 缓存，断网时回退旧快照。"""
    if host != "github.com" or method != "GET":
        return False
    for k, v in headers:
        if k.lower() == "cookie":
            return False
    return True


def cache_lookup(host, target, accept_enc, allow_stale=False):
    key = _cache_key(host, target)
    with CACHE_LOCK:
        ent = CACHE_MEM.get(key)
    if ent is None:
        meta_path = os.path.join(CACHE_DIR, key + ".json")
        body_path = os.path.join(CACHE_DIR, key + ".bin")
        if not (os.path.exists(meta_path) and os.path.exists(body_path)):
            return None
        try:
            meta = json.load(open(meta_path, "r", encoding="utf-8"))
        except Exception:
            return None
        ent = {"expire": meta["expire"], "enc": meta.get("enc", ""), "meta_path": meta_path,
               "body_path": body_path, "headers": meta["headers"], "status": meta.get("status", "HTTP/1.1 200 OK"),
               "stale_until": meta.get("stale_until", meta["expire"])}
        with CACHE_LOCK:
            CACHE_MEM[key] = ent
    limit = ent.get("stale_until", ent["expire"]) if allow_stale else ent["expire"]
    if time.time() > limit:
        return None
    if not _ae_supports(accept_enc, ent["enc"]):
        return None
    try:
        body = open(ent["body_path"], "rb").read()
    except Exception:
        return None
    return ent["status"], ent["headers"], body


def cache_store(host, target, status_line, headers, body, accept_enc, html=False):
    code = 200
    try:
        code = int(status_line.split()[1])
    except Exception:
        pass
    if code != 200:
        return
    stale_until = 0
    if html:
        ct = _resp_header(headers, "content-type").lower()
        if "text/html" not in ct:
            return
        if len(body) < 256 or len(body) > 6 * 1024 * 1024:
            return
        ttl = HTML_FRESH_TTL
        stale_until = time.time() + HTML_STALE_TTL
    else:
        if not cache_allowed(host, None, 200, headers):
            return
        if len(body) > 8 * 1024 * 1024 or len(body) == 0:
            return
        ttl = _cc_ttl(headers)
        if ttl < 600:
            return
    enc = ""
    for k, v in headers:
        if k.lower() == "content-encoding":
            enc = v.strip().lower()
    if enc and not _ae_supports(accept_enc, enc):
        return
    key = _cache_key(host, target)
    meta_path = os.path.join(CACHE_DIR, key + ".json")
    body_path = os.path.join(CACHE_DIR, key + ".bin")
    try:
        with open(body_path + ".tmp", "wb") as f:
            f.write(body)
        os.replace(body_path + ".tmp", body_path)
        json.dump({"expire": time.time() + ttl, "enc": enc, "headers": [list(h) for h in headers],
                   "status": status_line, "url": host + target, "size": len(body),
                   "stale_until": stale_until, "html": bool(html)},
                  open(meta_path + ".tmp", "w", encoding="utf-8"))
        os.replace(meta_path + ".tmp", meta_path)
        with CACHE_LOCK:
            CACHE_MEM[key] = {"expire": time.time() + ttl, "enc": enc, "meta_path": meta_path,
                              "body_path": body_path, "headers": headers, "status": status_line,
                              "stale_until": stale_until}
        _cache_prune()
    except Exception as e:
        log("cache store failed: %r" % e)


def _cache_prune():
    try:
        total = 0
        files = []
        for name in os.listdir(CACHE_DIR):
            p = os.path.join(CACHE_DIR, name)
            try:
                st = os.stat(p)
            except OSError:
                continue
            if name.endswith(".bin"):
                total += st.st_size
                files.append((st.st_mtime, p[:-4]))
        if total <= CACHE_LIMIT_BYTES:
            return
        files.sort()
        for _, stem in files:
            for suf in (".bin", ".json"):
                try:
                    os.remove(stem + suf)
                except OSError:
                    pass
            with CACHE_LOCK:
                CACHE_MEM.pop(os.path.basename(stem), None)
            total -= 0
            if total <= CACHE_LIMIT_BYTES * 0.8:
                break
    except Exception:
        pass


# =====================================================================
# 代理：HTTP / CONNECT / MITM
# =====================================================================
def _recv_until(sock, marker, limit=65536):
    buf = bytearray()
    while marker not in buf:
        if len(buf) > limit:
            raise ProtocolError("head too long")
        d = sock.recv(1)
        if not d:
            raise EOFError("client eof")
        buf += d
    return bytes(buf)


def _write_response(sock, status_line, headers, body, code, keep_alive, method):
    parts = [status_line + "\r\n"]
    orig_cl = None
    for k, v in headers:
        lk = k.lower()
        if lk == "content-length":
            orig_cl = v
            continue
        if lk in HOP:
            continue
        parts.append("%s: %s\r\n" % (k, v))
    if code not in (204, 304) and not (100 <= code < 200):
        if method == "HEAD":
            parts.append("Content-Length: %s\r\n" % (orig_cl or "0"))
        else:
            # 上游 chunked 被组装成完整 body，需要权威长度
            parts.append("Content-Length: %d\r\n" % len(body))
    parts.append("Connection: %s\r\n" % ("keep-alive" if keep_alive else "close"))
    parts.append("\r\n")
    out = "".join(parts).encode("latin-1", "replace")
    sock.sendall(out)
    if method != "HEAD" and code not in (204, 304) and not (100 <= code < 200) and body:
        sock.sendall(body)


TELEMETRY_HOSTS = ("collector.github.com",)


class ProxyHandler(socketserver.BaseRequestHandler):
    def handle(self):
        sock = self.request
        try:
            sock.settimeout(30.0)
            head = _recv_until(sock, b"\r\n\r\n")
        except Exception:
            return
        try:
            first = head.split(b"\r\n", 1)[0].decode("latin-1")
            parts = first.split(" ")
        except Exception:
            return
        if len(parts) < 2:
            return
        if parts[0].upper() == "CONNECT":
            hp = parts[1]
            if hp.startswith("["):
                host = hp[1:hp.index("]")]
                port = int(hp.split("]:", 1)[1]) if "]:" in hp else 443
            else:
                host, _, ps = hp.partition(":")
                port = int(ps or "443")
            host = host.lower()
            if get_pool(host) is None:
                self._tunnel(sock, host, port)
                return
            try:
                ctx = leaf_context(host)
                sock.sendall(b"HTTP/1.1 200 Connection Established\r\nProxy-agent: GitHubConnector/3.0\r\n\r\n")
                sock.settimeout(30.0)
                tls = ctx.wrap_socket(sock, server_side=True)
            except Exception:
                return
            try:
                tls.settimeout(CLIENT_IDLE)
                self._serve(tls, host)
            finally:
                try:
                    tls.close()
                except Exception:
                    pass
            return
        # 明文代理请求（绝对 URI）
        self._plain_proxy(sock, head, parts)

    def _tunnel(self, sock, host, port):
        try:
            up = socket.create_connection((host, port), timeout=8.0)
        except Exception:
            try:
                sock.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            except Exception:
                pass
            return
        try:
            sock.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        except Exception:
            up.close()
            return
        socks = [sock, up]
        try:
            while True:
                r, _, _ = select.select(socks, [], [], 120)
                if not r:
                    break
                for s in r:
                    d = s.recv(65536)
                    if not d:
                        return
                    (up if s is sock else sock).sendall(d)
        except Exception:
            pass
        finally:
            try:
                up.close()
            except Exception:
                pass

    def _plain_proxy(self, sock, head, parts):
        first = head.split(b"\r\n", 1)[0].decode("latin-1")
        method, target = parts[0], parts[1]
        if target.lower().startswith("http://") or target.lower().startswith("https://"):
            rest = target.split("://", 1)[1]
            hostport = rest.split("/", 1)[0]
            path = "/" + rest.split("/", 1)[1] if "/" in rest else "/"
        else:
            try:
                sock.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            except Exception:
                pass
            return
        host = hostport.split(":")[0].lower()
        if target.lower().startswith("https://"):
            # 明文问 https：直接 301 到 https，让浏览器走 CONNECT
            try:
                sock.sendall(("HTTP/1.1 301 Moved Permanently\r\nLocation: https://%s%s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n" % (hostport, path)).encode("latin-1"))
            except Exception:
                pass
            return
        if get_pool(host) is not None:
            # GitHub 的 http 也引导成 https
            try:
                sock.sendall(("HTTP/1.1 301 Moved Permanently\r\nLocation: https://%s%s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n" % (hostport, path)).encode("latin-1"))
            except Exception:
                pass
            return
        # 其它 http 站点：简单直通
        port = int(hostport.split(":")[1]) if ":" in hostport else 80
        try:
            up = socket.create_connection((host, port), timeout=8.0)
        except Exception:
            try:
                sock.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            except Exception:
                pass
            return
        try:
            hdr_lines = head.decode("latin-1").split("\r\n")
            new_lines = ["%s %s HTTP/1.1" % (method, path)]
            for ln in hdr_lines[1:]:
                if not ln:
                    continue
                lk = ln.split(":", 1)[0].lower()
                if lk in ("proxy-connection", "connection", "keep-alive"):
                    continue
                new_lines.append(ln)
            new_lines.append("Connection: close")
            up.sendall(("\r\n".join(new_lines) + "\r\n\r\n").encode("latin-1", "replace"))
            sock.settimeout(60.0)
            while True:
                d = sock.recv(65536)
                if not d:
                    break
                up.sendall(d)
        except Exception:
            pass
        try:
            while True:
                d = up.recv(65536)
                if not d:
                    break
                sock.sendall(d)
        except Exception:
            pass
        finally:
            up.close()

    def _serve(self, tls, default_host):
        rd = SockReader(tls)
        while True:
            try:
                req_line = rd.read_line(16384)
            except Exception:
                break
            if not req_line:
                break
            parts = req_line.decode("latin-1").split(" ", 2)
            if len(parts) < 3:
                break
            method, target, version = parts[0], parts[1], parts[2]
            headers = []
            ok = True
            try:
                while True:
                    line = rd.read_line(65536)
                    if not line:
                        break
                    k, _, v = line.partition(b":")
                    headers.append((k.decode("latin-1").strip(), v.decode("latin-1").strip()))
            except Exception:
                ok = False
            if not ok:
                break
            hlower = {k.lower(): v for k, v in headers}
            body = b""
            try:
                te = hlower.get("transfer-encoding", "").lower()
                expect = hlower.get("expect", "").lower()
                if "chunked" in te:
                    if expect == "100-continue":
                        tls.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
                    body = rd.read_chunked()
                elif "content-length" in hlower:
                    n = int((hlower.get("content-length") or "0").split(",")[0].strip() or 0)
                    if n > MAX_BODY:
                        raise ProtocolError("request too large")
                    if n > 0:
                        if expect == "100-continue":
                            tls.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
                        body = rd.read_exact(n)
            except Exception:
                try:
                    tls.sendall(b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                except Exception:
                    pass
                break
            host = hlower.get("host", default_host).split(":")[0].strip().lower()
            if not host:
                host = default_host
            conn_hdr = hlower.get("connection", "").lower()
            keep_alive = not (("close" in conn_hdr) or (version.upper().startswith("HTTP/1.0") and "keep-alive" not in conn_hdr))
            if target.lower().startswith("http://") or target.lower().startswith("https://"):
                rest = target.split("://", 1)[1]
                slash = rest.find("/")
                target = rest[slash:] if slash >= 0 else "/"
            if not target.startswith("/"):
                target = "/" + target
            STATS.add("requests")
            t0 = time.time()
            status_line = "HTTP/1.1 502 Bad Gateway"
            resp_headers = [("Content-Type", "text/html; charset=utf-8")]
            resp_body = b"<h1>502</h1>"
            code = 502
            try:
                if host in TELEMETRY_HOSTS or target.startswith("/_private/browser/stats"):
                    status_line, resp_headers, resp_body, code = "HTTP/1.1 204 No Content", [], b"", 204
                    STATS.add("telemetry")
                else:
                    ae = hlower.get("accept-encoding", "")
                    cached = None
                    if method == "GET":
                        cached = cache_lookup(host, target, ae)
                    if cached is not None:
                        status_line, resp_headers, resp_body = cached
                        code = int(status_line.split()[1])
                        STATS.add("cache_hits")
                    else:
                        html_ok = html_cacheable(host, target, method, headers)
                        fetched = None
                        up_err = None
                        if mirror_route(host, method, target) is not None:
                            try:
                                fetched = mirror_fetch(host, method, target, headers, body)
                                STATS.add("mirror_ok")
                            except Exception as me:
                                STATS.add("mirror_fail")
                                if DEBUG:
                                    log("mirror-fail %s %s: %s" % (host[:28], target[:40], str(me)[:120]))
                        if fetched is None:
                            try:
                                fetched = upstream_fetch(host, method, target, headers, body)
                            except Exception as ue:
                                up_err = ue
                        if fetched is None:
                            # 直连彻底失败：匿名页面回退到旧快照
                            stale = cache_lookup(host, target, ae, allow_stale=True) if html_ok else None
                            if stale is not None:
                                status_line, resp_headers, resp_body = stale
                                resp_headers = list(resp_headers) + [("X-Connector-Stale", "1"),
                                                                     ("Cache-Control", "no-store")]
                                code = int(status_line.split()[1])
                                STATS.add("stale_hits")
                            else:
                                raise up_err
                        else:
                            _ip, status_line, resp_headers, resp_body = fetched
                            code = int(status_line.split()[1])
                            try:
                                if method == "GET":
                                    cache_store(host, target, status_line, resp_headers, resp_body, ae,
                                                html=html_ok)
                            except Exception:
                                pass
                            STATS.add("ok")
                            STATS.add("bytes_rx", len(resp_body))
                _write_response(tls, status_line, resp_headers, resp_body, code, keep_alive, method)
                STATS.lat(time.time() - t0)
            except Exception as e:
                STATS.add("errors")
                log("req %s %s failed: %s" % (host, target[:60], e))
                try:
                    msg = ("<html><meta charset='utf-8'><body style='font-family:sans-serif;padding:40px'>"
                           "<h2>GitHub 连接器：这条线路暂时没接通</h2><p>%s %s</p>"
                           "<p style='color:#888'>%s</p><p>刷新重试，连接器会自动换线路。</p></body></html>" % (host, target[:80], str(e)[:300])).encode("utf-8")
                    _write_response(tls, "HTTP/1.1 502 Bad Gateway", [("Content-Type", "text/html; charset=utf-8")], msg, 502, False, method)
                except Exception:
                    pass
                break
            if not keep_alive:
                break


class ProxyTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128


# =====================================================================
# PAC / 状态 / 面板
# =====================================================================
PAC_JS = """function FindProxyForURL(url, host) {
  var h = host.toLowerCase();
  if (h === "github.com" || dnsDomainIs(h, ".github.com")) return "PROXY 127.0.0.1:%d";
  if (h === "githubassets.com" || dnsDomainIs(h, ".githubassets.com")) return "PROXY 127.0.0.1:%d";
  if (h === "githubusercontent.com" || dnsDomainIs(h, ".githubusercontent.com")) return "PROXY 127.0.0.1:%d";
  if (h === "github.community" || dnsDomainIs(h, ".github.community")) return "PROXY 127.0.0.1:%d";
  return "DIRECT";
}
""" % (PROXY_PORT, PROXY_PORT, PROXY_PORT, PROXY_PORT)

DASH_HTML = r"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>GitHub 连接器</title>
<style>
:root{color-scheme:dark}
*{box-sizing:border-box}
body{margin:0;background:#0b0f14;color:#e6edf3;font:14px/1.5 "Segoe UI","Microsoft YaHei",system-ui,sans-serif}
.wrap{max-width:1000px;margin:0 auto;padding:34px 24px 60px}
header{display:flex;align-items:center;gap:14px;margin-bottom:22px}
h1{font-size:22px;margin:0;letter-spacing:.5px}
.ver{font-size:12px;color:#7d8590;font-weight:400;margin-left:6px}
.pill{padding:4px 12px;border-radius:999px;font-size:12px;background:#1f6feb33;color:#79c0ff;border:1px solid #1f6feb66}
.pill.ok{background:#23863633;color:#56d364;border-color:#23863688}
.pill.warn{background:#9e6a0333;color:#e3b341;border-color:#9e6a0388}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:26px}
.card{background:linear-gradient(180deg,#111820,#0d131a);border:1px solid #21262d;border-radius:12px;padding:16px 16px 14px}
.card .k{font-size:12px;color:#7d8590;margin-bottom:4px}
.card .v{font-size:26px;font-weight:600;font-variant-numeric:tabular-nums}
.card .u{font-size:12px;color:#7d8590;margin-left:4px;font-weight:400}
h2{font-size:14px;color:#8b949e;font-weight:600;margin:24px 0 10px;letter-spacing:.5px}
table{width:100%;border-collapse:collapse;font-size:13px}
th{text-align:left;color:#7d8590;font-weight:500;padding:8px 10px;border-bottom:1px solid #21262d}
td{padding:9px 10px;border-bottom:1px solid #161b22;font-variant-numeric:tabular-nums}
td.ip{font-family:Consolas,"Cascadia Mono",monospace;color:#79c0ff}
.badge{display:inline-block;padding:2px 8px;border-radius:6px;font-size:11px;background:#21262d;color:#8b949e}
footer{margin-top:26px;color:#7d8590;font-size:12px;line-height:2}
a{color:#58a6ff;text-decoration:none}
a:hover{text-decoration:underline}
.btns{display:flex;gap:10px;margin-left:auto}
.btn{display:inline-block;padding:7px 14px;border-radius:8px;border:1px solid #30363d;background:#21262d;color:#e6edf3;font-size:13px;cursor:pointer;text-decoration:none}
.btn:hover{border-color:#58a6ff;text-decoration:none}
.btn.green{background:#238636;border-color:#2ea043}
.hint{color:#8b949e;font-size:12px;margin-top:8px}
</style></head><body><div class="wrap">
<header><h1>GitHub 连接器<span class="ver" id="ver"></span></h1><div class="pill" id="state">连接中…</div>
<div class="btns"><a class="btn green" href="https://github.com/" target="_blank">打开 GitHub</a><button class="btn" id="stopBtn">停止并还原</button></div></header>
<div class="grid" id="cards"></div>
<h2>上游线路（按实测排序）</h2>
<table><thead><tr><th>域名</th><th>首选 IP</th><th>握手耗时</th><th>成功</th><th>失败</th><th>备选</th></tr></thead><tbody id="rows"></tbody></table>
<footer>
<div>本地代理 <b id="proxy">127.0.0.1:7810</b> · PAC <span id="pac"></span> · 本地 CA：当前用户受信任根</div>
<div>只接管 github.com / githubassets.com / githubusercontent.com 系域名，其它流量完全直连。API / raw / 归档 / Release / git 走镜像加速（gh-proxy.com），网页走多线路竞速 + 离线快照；停止或关闭后自动还原系统 PAC，不写 hosts、不改 DNS。</div>
<div class="hint" id="hint"></div>
</footer></div>
<script>
function $(id){return document.getElementById(id)}
function esc(s){return String(s).replace(/[&<>"]/g,function(c){return({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'})[c]})}
function fmt(n){n=Number(n)||0;if(n>=1048576)return (n/1048576).toFixed(1)+'MB';if(n>=1024)return (n/1024).toFixed(0)+'KB';return n}
async function tick(){
  try{
    const r=await fetch('/api/status',{cache:'no-store'});
    const j=await r.json();
    $('ver').textContent=' v'+j.version;
    const st=$('state');
    if(j.ready && j.pac.active){st.textContent='运行中 · 已接管';st.className='pill ok'}
    else if(j.ready){st.textContent='运行中 · 未接管';st.className='pill warn'}
    else {st.textContent='启动中…';st.className='pill'}
    const s=j.stats;
    $('cards').innerHTML=[
      ['请求总数',s.requests,''],['缓存命中',s.cache_hits,'次'],['镜像加速',s.mirror_ok,'次'],
      ['离线快照',s.stale_hits,'次'],['上游重试',s.retries,'次'],['对冲获胜',s.hedge_wins,'次'],
      ['连接复用',s.reused,'次'],['平均耗时',s.avg_ms,'ms'],['失败',s.errors,'次']
    ].map(function(c){return '<div class="card"><div class="k">'+c[0]+'</div><div class="v">'+c[1]+'<span class="u">'+c[2]+'</span></div></div>'}).join('');
    $('rows').innerHTML=(j.hosts||[]).slice(0,12).map(function(h){
      var t=h.top[0]||{};
      return '<tr><td>'+esc(h.host)+'</td><td class="ip">'+esc(t.ip||'-')+'</td><td>'+(t.lat_ms?t.lat_ms+' ms':'-')+'</td><td>'+t.ok+'</td><td>'+t.fail+'</td><td><span class="badge">'+(h.n-1)+' 个</span></td></tr>'
    }).join('')||'<tr><td colspan="6" style="color:#7d8590">还没有流量，打开 github.com 试试</td></tr>';
    $('proxy').textContent=j.proxy;
    $('pac').textContent=j.pac.url+(j.pac.active?'（已设置）':'（未设置）');
    $('hint').textContent='运行时长 '+Math.round(j.uptime)+' 秒 · 进程 '+j.pid+' · 本地面板 127.0.0.1:'+location.port;
  }catch(e){$('state').textContent='连接器已停止';$('state').className='pill warn'}
}
$('stopBtn').onclick=async function(){try{await fetch('/api/stop')}catch(e){} setTimeout(tick,800)};
setInterval(tick,1500); tick();
</script></body></html>
"""


def build_status():
    hosts = []
    with POOLS_LOCK:
        pools = list(POOLS.values())
    for p in pools:
        top = p.top(3)
        if not top:
            continue
        hosts.append({"host": p.host, "top": top, "n": len(p.ips)})
    hosts.sort(key=lambda x: -(x["top"][0]["ok"] * 10 + x["top"][0]["fail"]))
    return {"version": VERSION, "title": TITLE, "pid": os.getpid(),
            "uptime": round(time.time() - START_TS, 1), "ready": G["ready"],
            "ca_installed": G["ca_installed"], "pac": G["pac"], "proxy": "127.0.0.1:%d" % PROXY_PORT,
            "stats": STATS.snapshot(), "hosts": hosts[:16]}


class DashHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        ctype = "text/plain; charset=utf-8"
        body = b""
        code = 200
        if path == "/proxy.pac":
            ctype = "application/x-ns-proxy-autoconfig"
            body = PAC_JS.encode("ascii")
        elif path == "/api/status":
            ctype = "application/json; charset=utf-8"
            body = json.dumps(build_status(), ensure_ascii=False).encode("utf-8")
        elif path == "/api/stop":
            ctype = "application/json"
            body = b'{"ok":true,"stopping":true}'
            threading.Thread(target=_delayed_stop, daemon=True).start()
        elif path in ("/", "/index.html"):
            ctype = "text/html; charset=utf-8"
            body = DASH_HTML.encode("utf-8")
        else:
            code = 404
            body = b"not found"
        try:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
        except Exception:
            pass


def _delayed_stop():
    time.sleep(0.25)
    STOP.set()


STOP = threading.Event()


# =====================================================================
# Windows 系统设置：PAC 与 CA
# =====================================================================
INET_KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"


def _reg_get(name):
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, INET_KEY, 0, winreg.KEY_READ) as k:
            v, _ = winreg.QueryValueEx(k, name)
            return v
    except Exception:
        return None


def _reg_set(name, value):
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, INET_KEY, 0, winreg.KEY_SET_VALUE) as k:
        if value is None:
            try:
                winreg.DeleteValue(k, name)
            except FileNotFoundError:
                pass
        else:
            winreg.SetValueEx(k, name, 0, winreg.REG_SZ, value)


def _notify_wininet():
    try:
        ctypes.windll.wininet.InternetSetOptionW(0, 39, 0, 0)  # SETTINGS_CHANGED
        ctypes.windll.wininet.InternetSetOptionW(0, 37, 0, 0)  # REFRESH
    except Exception:
        pass


def _load_state():
    try:
        return json.load(open(STATE_FILE, "r", encoding="utf-8"))
    except Exception:
        return {}


def _save_state(st):
    json.dump(st, open(STATE_FILE, "w", encoding="utf-8"))


def install_pac():
    st = _load_state()
    cur = _reg_get("AutoConfigURL")
    if not st.get("pac_active"):
        st["prev_autoconfig_present"] = cur is not None
        st["prev_autoconfig"] = cur
        st["pac_active"] = True
        _save_state(st)
    if cur != PAC_URL:
        _reg_set("AutoConfigURL", PAC_URL)
        _notify_wininet()
    G["pac"] = {"active": True, "url": PAC_URL, "prev": st.get("prev_autoconfig")}
    log("PAC installed: %s (prev=%r)" % (PAC_URL, st.get("prev_autoconfig")))


def restore_pac():
    st = _load_state()
    if not st.get("pac_active"):
        G["pac"] = {"active": False, "url": PAC_URL, "prev": st.get("prev_autoconfig")}
        return
    prev = st.get("prev_autoconfig") if st.get("prev_autoconfig_present") else None
    try:
        _reg_set("AutoConfigURL", prev)
        _notify_wininet()
    except Exception as e:
        log("restore_pac failed: %r" % e)
    st["pac_active"] = False
    _save_state(st)
    G["pac"] = {"active": False, "url": PAC_URL, "prev": prev}
    log("PAC restored -> %r" % (prev,))


def _run(cmd, timeout=25):
    flags = 0x08000000 if os.name == "nt" else 0
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           errors="replace", creationflags=flags)
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    except Exception as e:
        return -1, repr(e)


def ca_trusted():
    rc, out = _run(["certutil", "-user", "-store", "Root", CA_CN])
    return CA_CN in out and rc == 0


def ensure_ca_installed():
    if not os.path.exists(CA_CRT):
        ensure_ca()
    if ca_trusted():
        return True
    rc, out = _run(["certutil", "-user", "-addstore", "Root", CA_CRT])
    ok = ca_trusted()
    log("certutil addstore rc=%s ok=%s out=%r" % (rc, ok, out[-200:]))
    return ok


def uninstall_ca():
    rc, out = _run(["certutil", "-user", "-delstore", "Root", CA_CN])
    log("certutil delstore rc=%s out=%r" % (rc, out[-200:]))
    return rc == 0


# =====================================================================
# 守护进程业务
# =====================================================================
def _port_open(port, host=BIND):
    try:
        with socket.create_connection((host, port), timeout=0.4):
            return True
    except Exception:
        return False


def _http_json(url, timeout=3.0):
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "GitHubConnector"})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8"))
    except Exception:
        return None


def _write_pid():
    try:
        open(PID_FILE, "w").write(str(os.getpid()))
    except Exception:
        pass


def _read_pid():
    try:
        return int(open(PID_FILE).read().strip())
    except Exception:
        return None


def _warmup():
    try:
        for host in ("github.com", "github.githubassets.com", "api.github.com"):
            try:
                upstream_fetch(host, "HEAD", "/", [], b"")
            except Exception as e:
                log("warmup %s: %s" % (host, e))
    except Exception:
        pass


def run_daemon(no_pac=False):
    ensure_dirs()
    ensure_ca()
    proxy_srv = ProxyTCPServer((BIND, PROXY_PORT), ProxyHandler)
    web_srv = http.server.ThreadingHTTPServer((BIND, WEB_PORT), DashHandler)
    web_srv.daemon_threads = True
    threading.Thread(target=proxy_srv.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True, name="proxy").start()
    threading.Thread(target=web_srv.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True, name="web").start()
    threading.Thread(target=prewarm_certs, daemon=True, name="prewarm").start()
    load_learned()
    G["ca_installed"] = ensure_ca_installed()
    if not no_pac:
        try:
            install_pac()
        except Exception as e:
            log("install_pac failed: %r" % e)
    else:
        G["pac"] = {"active": False, "url": PAC_URL, "prev": None}
    _write_pid()
    G["ready"] = True
    log("daemon ready pid=%d" % os.getpid())
    threading.Thread(target=_warmup, daemon=True).start()
    try:
        while not STOP.is_set():
            STOP.wait(0.5)
    finally:
        if not no_pac:
            restore_pac()
        save_learned()
        try:
            proxy_srv.shutdown()
            web_srv.shutdown()
        except Exception:
            pass
        try:
            if _read_pid() == os.getpid():
                os.remove(PID_FILE)
        except Exception:
            pass
        log("daemon stopped")


# =====================================================================
# 命令行
# =====================================================================
def _python_for_daemon():
    exe = sys.executable
    d = os.path.dirname(os.path.abspath(exe))
    # 优先 pythonw 隐藏窗口
    for name in ("pythonw.exe", os.path.basename(exe)):
        p = os.path.join(d, name)
        if os.path.exists(p):
            return p
    return exe


def _spawn_daemon(no_pac=False):
    args = [_python_for_daemon(), os.path.abspath(__file__), "--daemon"]
    if no_pac:
        args.append("--no-pac")
    flags = 0
    if os.name == "nt":
        flags = 0x00000008 | 0x00000200 | 0x08000000  # DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW
    env = dict(os.environ)
    env["PYTHONUTF8"] = "1"
    subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     creationflags=flags, close_fds=True, cwd=os.path.dirname(os.path.abspath(__file__)), env=env)


def _print_status(st):
    s = st.get("stats", {})
    print("  GitHub 连接器 v%s —— %s" % (st.get("version"), "已接管，打开 GitHub 即可" if st.get("pac", {}).get("active") else "运行中（未接管系统 PAC）"))
    print("  本地代理 : 127.0.0.1:%d" % PROXY_PORT)
    print("  状态面板 : http://127.0.0.1:%d/" % WEB_PORT)
    print("  证书信任 : %s" % ("已装入当前用户受信任根" if st.get("ca_installed") else "未安装"))
    print("  请求 %s · 缓存命中 %s · 镜像加速 %s · 离线快照 %s · 重试 %s · 对冲 %s · 平均 %sms" % (
        s.get("requests", 0), s.get("cache_hits", 0), s.get("mirror_ok", 0), s.get("stale_hits", 0),
        s.get("retries", 0), s.get("hedge_wins", 0), s.get("avg_ms", 0)))
    hosts = st.get("hosts") or []
    for h in hosts[:5]:
        t = (h.get("top") or [{}])[0]
        print("    %-32s %-16s %sms  ok=%s fail=%s" % (h.get("host"), t.get("ip"), t.get("lat_ms"), t.get("ok"), t.get("fail")))


def cmd_start(no_pac=False, no_open=False):
    existing = _http_json("http://127.0.0.1:%d/api/status" % WEB_PORT, timeout=1.0)
    if existing is None:
        _spawn_daemon(no_pac=no_pac)
        deadline = time.time() + 40
        while time.time() < deadline:
            st = _http_json("http://127.0.0.1:%d/api/status" % WEB_PORT, timeout=1.0)
            if st and st.get("ready"):
                break
            time.sleep(0.3)
        existing = _http_json("http://127.0.0.1:%d/api/status" % WEB_PORT, timeout=1.0)
    if existing is None:
        print("[失败] 守护进程没有在 40 秒内启动，查看日志：%s" % LOG_FILE)
        return 1
    _print_status(existing)
    prev = (existing.get("pac") or {}).get("prev")
    if existing.get("pac", {}).get("active") and prev:
        print("  注意：原 PAC 被保存并覆盖（%s），停止时会还原。" % prev)
    if not existing.get("ca_installed"):
        print("  [警告] 本地 CA 未装入受信任根，浏览器会报证书错误。请检查 certutil。")
    if not no_open and existing.get("pac", {}).get("active"):
        try:
            os.startfile("http://127.0.0.1:%d/" % WEB_PORT)
        except Exception:
            pass
    return 0 if existing.get("ready") else 1


def cmd_stop():
    st = _http_json("http://127.0.0.1:%d/api/stop" % WEB_PORT, timeout=3.0)
    ok = st is not None
    if not ok:
        pid = _read_pid()
        if pid and _port_open(PROXY_PORT):
            _run(["taskkill", "/PID", str(pid), "/T", "/F"])
    for _ in range(60):
        if not _port_open(PROXY_PORT) and not _port_open(WEB_PORT):
            break
        time.sleep(0.25)
    alive = _port_open(PROXY_PORT) or _port_open(WEB_PORT)
    if not alive:
        # 兜底：若仍标着 pac_active，这里补一次还原
        try:
            stt = _load_state()
            if stt.get("pac_active"):
                restore_pac()
        except Exception:
            pass
    print("已停止，PAC 已还原。" if not alive else "停止失败：端口仍被占用。")
    return 0 if not alive else 1


def cmd_status():
    st = _http_json("http://127.0.0.1:%d/api/status" % WEB_PORT, timeout=1.5)
    if not st:
        print("GitHub 连接器：未运行")
        return 1
    _print_status(st)
    return 0


def cmd_uninstall():
    cmd_stop()
    try:
        if ca_trusted():
            uninstall_ca()
            print("已删除当前用户受信任根里的本地 CA。")
    except Exception:
        pass
    print("已卸载系统接管。数据目录保留：%s（不再需要可手动删除）" % DATA)
    return 0


def cmd_reset():
    cmd_stop()
    for p in (CA_JSON, CA_CRT, CA_KEY_PEM):
        try:
            os.remove(p)
        except OSError:
            pass
    try:
        for f in os.listdir(CERTS):
            os.remove(os.path.join(CERTS, f))
    except OSError:
        pass
    try:
        uninstall_ca()
    except Exception:
        pass
    print("已重置 CA 与派生证书，下次启动重新生成。")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(add_help=True)
    ap.add_argument("--start", action="store_true")
    ap.add_argument("--stop", action="store_true")
    ap.add_argument("--status", action="store_true")
    ap.add_argument("--uninstall", action="store_true")
    ap.add_argument("--reset", action="store_true")
    ap.add_argument("--daemon", action="store_true")
    ap.add_argument("--no-pac", action="store_true")
    ap.add_argument("--no-open", action="store_true")
    args = ap.parse_args(argv)
    if args.daemon:
        run_daemon(no_pac=args.no_pac)
        return 0
    if args.stop:
        return cmd_stop()
    if args.uninstall:
        return cmd_uninstall()
    if args.reset:
        return cmd_reset()
    if args.status:
        return cmd_status()
    if args.start:
        return cmd_start(no_pac=args.no_pac, no_open=args.no_open)
    print("用法: GitHub连接器.py --start | --stop | --status | --uninstall | --reset")
    return 0


if __name__ == "__main__":
    _code = main()
    # daemon 模式正常退出即可
    sys.exit(_code)
