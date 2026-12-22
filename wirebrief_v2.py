#!/usr/bin/env python3
"""
WireBrief v2 - runs tshark once over a capture and builds a forensic report (HTML + Markdown).

Usage:
    python3 wirebrief_v2.py capture.pcapng
    python3 wirebrief_v2.py capture.pcapng -o report_out --ipv6
Requirements: Python 3.8+ and tshark in PATH. No external libraries.
"""
import argparse, bisect, struct, csv, hashlib, html, ipaddress, math, re, shutil, statistics, subprocess, sys, tempfile
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

ALLOW_DOMAINS = """ocsp.pki.goog ocsp.digicert.com ocsp.sectigo.com ocsp.godaddy.com ocsp.globalsign.com
ocsp.amazontrust.com lencr.org phicdn.net googlesyndication.com doubleclick.net google-analytics.com
googletagmanager.com googletagservices.com googleadservices.com gstatic.com googleapis.com googlevideo.com
ytimg.com ggpht.com criteo.com criteo.net creativecdn.com rubiconproject.com pubmatic.com adnxs.com
casalemedia.com smartadserver.com 3lift.com openx.net openxcdn.net lijit.com id5-sync.com crwdcntrl.net
rlcdn.com adsrvr.org bidswitch.net smilewanted.com vlitag.com vliplatform.com a-mo.net amazon-adsystem.com
mozilla.com mozilla.net mozgcp.net akamaiedge.net akamai.net cloudflareinsights.com""".split()

STD_PORTS = {20, 21, 22, 23, 25, 53, 67, 68, 80, 110, 123, 135, 137, 138, 139, 143, 389, 443, 445, 465,
             514, 587, 993, 995, 1433, 3306, 3389, 5353, 5432, 8080, 8443}
UDP_SKIP = {53, 67, 68, 123, 137, 138, 1900, 5353}
WATCH = ["pastebin.com", "paste.ee", "hastebin.com", "ghostbin.com", "ghostbin.co", "transfer.sh",
         "anonfiles.com", "ngrok.io", "ngrok.com", "ngrok-free.app", "duckdns.org", "no-ip.com", "no-ip.org",
         "ddns.net", "trycloudflare.com", "githubusercontent.com", "telegram.org", "t.me", "discord.com",
         "discordapp.com", "bit.ly", "onion", "mega.nz", "temp.sh"]
EXEC_EXT = re.compile(r"\.(exe|dll|ps1|bat|vbs|hta|scr|msi|jar|sh|elf|bin|cmd|js)(\?|$)", re.I)
ARCH_EXT = re.compile(r"\.(zip|rar|7z|gz|tgz|iso|img|cab)(\?|$)", re.I)
WEB_EXT = re.compile(r"\.(php|asp|aspx|jsp|cgi)(\?|$)", re.I)
CT_SUS = ("octet-stream", "x-msdownload", "x-dosexec", "x-msdos-program", "x-executable", "x-msi",
          "zip", "x-7z", "x-rar", "java-archive")
SCRIPT_UA = re.compile(r"(python|curl|wget|powershell|go-http|java/|libwww|MSIE [4-6]\.)", re.I)
SEV = {"High": 0, "Medium": 1, "Low": 2}
SEVCLS = {"High": "hi", "Medium": "md", "Low": "lo"}
esc = html.escape

REQUIRED = ["frame.number", "frame.time_epoch", "frame.len", "ip.src", "ip.dst", "ipv6.src", "ipv6.dst",
            "tcp.stream", "tcp.srcport", "tcp.dstport", "tcp.flags", "tcp.len", "udp.srcport", "udp.dstport",
            "udp.length", "_ws.col.Protocol", "dns.flags.response", "dns.qry.name", "dns.a", "dns.aaaa",
            "dns.flags.rcode", "http.request.method", "http.host", "http.request.uri", "http.user_agent",
            "http.response.code", "http.request_in", "http.content_type", "tls.handshake.type",
            "tls.handshake.extensions_server_name"]
OPTIONAL = ["udp.stream", "tls.handshake.ja3", "http.content_length"]


# ───────────────────────── helpers ─────────────────────────
def run(cmd):
    p = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
    if p.returncode != 0:
        raise RuntimeError(p.stderr.strip() or "tshark failed")
    return p.stdout


def tshark_rows(pcap, flt, cols):
    """Stream tshark field output row by row (keeps memory flat on big captures)."""
    cmd = ["tshark", "-r", pcap, "-n", "-Y", flt, "-T", "fields", "-E", "separator=/t",
           "-E", "occurrence=a", "-E", "aggregator=,"]
    for c in cols:
        cmd += ["-e", c]
    err = tempfile.TemporaryFile()
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=err, text=True, errors="replace")
    n = len(cols)
    for line in p.stdout:
        r = line.rstrip("\n").split("\t")
        if len(r) < n:
            r += [""] * (n - len(r))
        yield r
    p.wait()
    if p.returncode != 0:
        err.seek(0)
        raise RuntimeError(err.read().decode("utf-8", "replace").strip() or "tshark failed")


def supported_optional(pcap):
    ok = []
    for f in OPTIONAL:
        p = subprocess.run(["tshark", "-r", pcap, "-n", "-c", "1", "-T", "fields", "-e", f],
                           capture_output=True, text=True, errors="replace")
        if p.returncode == 0:
            ok.append(f)
    return ok


def first(s):
    return s.split(",")[0] if s else ""


def internal(ip):
    try:
        p = ipaddress.ip_address(ip)
        return p.is_private and not (p.is_multicast or p.is_unspecified or p.is_loopback
                                     or ip == "255.255.255.255")
    except ValueError:
        return False


def special(ip):
    """Multicast, broadcast, loopback, unspecified: never a real outside host."""
    try:
        p = ipaddress.ip_address(ip)
        return p.is_multicast or p.is_unspecified or p.is_loopback or ip == "255.255.255.255"
    except ValueError:
        return False


def readability(b):
    """Describe sent content in plain words: readable text or not."""
    if not b:
        return ""
    printable = sum(32 <= c < 127 or c in (9, 10, 13) for c in b) / len(b)
    ent = entropy(b.decode("latin-1"))
    if printable >= 0.9:
        return "readable text"
    if ent >= 5.5 or printable < 0.7:
        return "not readable text (looks encrypted or encoded)"
    return "partly readable"


def hb(n):
    for u in ("B", "KB", "MB", "GB"):
        if n < 1024 or u == "GB":
            return f"{n:.0f} {u}" if u == "B" else f"{n:.1f} {u}"
        n /= 1024


def ts(t):
    return datetime.fromtimestamp(float(t), tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def entropy(s):
    c = Counter(s)
    return -sum(v / len(s) * math.log2(v / len(s)) for v in c.values()) if s else 0


def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for ch in iter(lambda: f.read(1 << 20), b""):
            h.update(ch)
    return h.hexdigest()


def ep(ip, port=""):
    if port == "" or port is None:
        return ip
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


def addr_f(ip):
    return "ipv6.addr" if ":" in ip else "ip.addr"


def pair_filter(a, b, proto=None, port=None):
    f = f"{addr_f(a)} == {a} && {addr_f(b)} == {b}"
    if proto and port:
        f += f" && {proto.lower()}.port == {port}"
    return f


def cn(f):
    """Number of separate connections/exchanges in a flow (UDP bursts count separately)."""
    return len(f["bursts"]) if f["proto"] == "UDP" else 1


def host_only(h):
    return h.rsplit(":", 1)[0] if h.count(":") == 1 else h


def short(s, n=70):
    return s if len(s) <= n else s[:n - 1] + "…"


# ───────────────────────── file identification ─────────────────────────
def identify(data):
    """Return (label, kind). kind: exe, dll, elf, zip, pdf, script, text, fake_mz, other."""
    if data[:2] == b"MZ":
        if len(data) >= 0x40:
            off = int.from_bytes(data[0x3C:0x40], "little")
            if 0x40 <= off <= len(data) - 24 and data[off:off + 4] == b"PE\0\0":
                nsec = int.from_bytes(data[off + 6:off + 8], "little")
                chars = int.from_bytes(data[off + 22:off + 24], "little")
                opt = int.from_bytes(data[off + 24:off + 26], "little") if len(data) >= off + 26 else 0
                if 1 <= nsec <= 96 and opt in (0x10B, 0x20B):
                    if chars & 0x2000:
                        return "Windows DLL (valid PE header)", "dll"
                    return "Windows program (valid PE header)", "exe"
        return "Not a real program: starts with MZ but has no valid Windows header", "fake_mz"
    if data[:4] == b"\x7fELF" and len(data) >= 52 and data[4] in (1, 2):
        return "Linux program (valid ELF header)", "elf"
    if data[:4] == b"PK\x03\x04":
        return "ZIP-based archive", "zip"
    if data[:4] == b"%PDF":
        return "PDF document", "pdf"
    if data[:2] == b"#!":
        return "Script", "script"
    head = data[:512].lower()
    if head.startswith(b"<?php") or b"<html" in head or b"<?php" in head:
        return "Web page / PHP script", "script"
    try:
        data[:512].decode("utf-8")
        if data and all(c >= 9 for c in data[:512]):
            return "Plain text", "text"
    except UnicodeDecodeError:
        pass
    if data[:2] == b"\x30\x82":
        return "Certificate / OCSP data", "other"
    return "Unknown binary", "other"


# ───────────────────────── data collection (one tshark pass) ─────────────────────────
class Cap:
    pass


USER_DIRS = ("\\downloads\\", "\\desktop\\", "\\appdata\\local\\temp\\", "\\windows\\temp\\",
             "\\users\\public\\", "\\appdata\\roaming\\", "/tmp/", "/dev/shm/")
SHELLS = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe",
          "regsvr32.exe", "bash", "sh", "python.exe", "python3"}


def read_process_info(pcap):
    """Read process records written by Wireshark 5 (--process-info) straight from a pcapng file.
    Returns ({pid: info}, {frame number: pid}). Both are empty when the capture has none."""
    procs, fpid = {}, {}
    try:
        fh = open(pcap, "rb")
    except OSError:
        return procs, fpid
    with fh:
        head = fh.read(12)
        if len(head) < 12 or head[:4] != b"\x0a\x0d\x0d\x0a":
            return procs, fpid  # not pcapng: no process data possible
        fh.seek(0)
        e = "<"
        frame = 0
        while True:
            h = fh.read(8)
            if len(h) < 8:
                break
            if h[:4] == b"\x0a\x0d\x0d\x0a":  # section header: read its byte order first
                bom = fh.read(4)
                e = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
                blen = struct.unpack(e + "I", h[4:8])[0]
                fh.seek(blen - 12, 1)
                continue
            btype, blen = struct.unpack(e + "II", h)
            if blen < 12:
                break
            if btype in (2, 3, 6):
                frame += 1
            if btype not in (6, 0xBAD, 0x40000BAD):
                fh.seek(blen - 8, 1)
                continue
            body = fh.read(blen - 8)
            if btype == 6:
                if len(body) < 24:
                    continue
                capl = struct.unpack(e + "I", body[12:16])[0]
                o = 20 + ((capl + 3) & ~3)
                opts = body[o:-4]
                j = 0
                while j + 4 <= len(opts):
                    code, ln = struct.unpack(e + "HH", opts[j:j + 4])
                    if code == 0:
                        break
                    if code == 8 and ln >= 4:  # process id (+ thread id)
                        fpid[frame] = struct.unpack(e + "I", opts[j + 4:j + 8])[0]
                    j += 4 + ((ln + 3) & ~3)
            else:
                if len(body) < 16 or struct.unpack(e + "I", body[:4])[0] != 32622:  # Wireshark's own records
                    continue
                pid = struct.unpack(e + "I", body[12:16])[0]
                info, j = {"pid": pid}, 16
                while j + 4 <= len(body) - 4:
                    code, ln = struct.unpack(e + "HH", body[j:j + 4])
                    if code == 0:
                        break
                    v = body[j + 4:j + 4 + ln]
                    if code == 2:
                        info["name"] = v.rstrip(b"\0").decode("utf-8", "replace")
                    elif code == 3:
                        info["path"] = v.rstrip(b"\0").decode("utf-8", "replace")
                    elif code == 4:
                        info["cmd"] = " ".join(x.decode("utf-8", "replace") for x in v.split(b"\0") if x)
                    elif code == 5 and ln >= 4:
                        info["ppid"] = struct.unpack(e + "I", v[:4])[0]
                    elif code == 7:
                        info["user"] = v.rstrip(b"\0").decode("utf-8", "replace")
                    elif code == 9 and ln == 8:
                        ns = struct.unpack(e + "Q", v)[0]
                        info["start"] = ns / 1e9 if ns > 1e17 else None
                    j += 4 + ((ln + 3) & ~3)
                procs[pid] = info
    return procs, fpid


def collect(pcap, use_v6, optional, fpid=None):
    cols = REQUIRED + optional
    cap = Cap()
    cap.frames = cap.bytes = cap.v6_skipped = 0
    cap.t0 = cap.t1 = None
    cap.protos, cap.pbytes = Counter(), Counter()
    cap.sent, cap.recv = Counter(), Counter()
    cap.flows = {}
    cap.dns_ans = defaultdict(list)
    cap.dns_q = {}
    cap.dns_q_by_client = Counter()
    cap.nx = {}
    cap.http_reqs, cap.http_resp = {}, {}
    cap.tls = []
    flt = "ip or ipv6"
    for r in tshark_rows(pcap, flt, cols):
        x = dict(zip(cols, r))
        try:
            t = float(x["frame.time_epoch"])
            fn = int(x["frame.number"])
        except ValueError:
            continue
        v4 = first(x["ip.src"])
        if v4:
            src, dst = v4, first(x["ip.dst"])
        elif first(x["ipv6.src"]):
            if not use_v6:
                cap.v6_skipped += 1
                continue
            src, dst = first(x["ipv6.src"]), first(x["ipv6.dst"])
        else:
            continue
        ln = int(first(x["frame.len"]) or 0)
        cap.frames += 1
        cap.bytes += ln
        cap.t0 = t if cap.t0 is None else min(cap.t0, t)
        cap.t1 = t if cap.t1 is None else max(cap.t1, t)
        pcol = x["_ws.col.Protocol"]
        cap.protos[pcol] += 1
        cap.pbytes[pcol] += ln
        cap.sent[src] += ln
        cap.recv[dst] += ln

        tsp, tdp = first(x["tcp.srcport"]), first(x["tcp.dstport"])
        usp, udp_ = first(x["udp.srcport"]), first(x["udp.dstport"])
        stream = first(x["tcp.stream"])
        flow = None
        if tsp and tdp:
            proto, sp, dp = "TCP", int(tsp), int(tdp)
            payload = int(first(x["tcp.len"]) or 0)
            key = ("t", stream)
        elif usp and udp_:
            proto, sp, dp = "UDP", int(usp), int(udp_)
            payload = max(int(first(x["udp.length"]) or 8) - 8, 0)
            us = first(x.get("udp.stream", ""))
            key = ("u", us) if us else ("u",) + tuple(sorted([(src, sp), (dst, dp)]))
        else:
            proto = None
        if proto:
            flow = cap.flows.get(key)
            if flow is None:
                flow = cap.flows[key] = {"proto": proto, "first": (src, sp, dst, dp), "syn": None,
                                         "pb": defaultdict(int), "n": 0, "t0": t, "t1": t, "last": t,
                                         "frame": fn, "stream": stream if proto == "TCP" else "",
                                         "bursts": [t], "sni": "", "host": "", "ja3": "", "pids": Counter()}
            if fpid and fn in fpid:
                flow["pids"][fpid[fn]] += 1
            flow["pb"][(src, sp)] += payload
            flow["n"] += 1
            flow["t1"] = t
            if proto == "UDP" and t - flow["last"] > 1.0:
                flow["bursts"].append(t)
            flow["last"] = t
            if proto == "TCP":
                try:
                    if int(first(x["tcp.flags"]), 16) & 0x12 == 0x02 and not flow["syn"]:
                        flow["syn"] = (src, sp, dst, dp)
                except ValueError:
                    pass

        # DNS
        qn = first(x["dns.qry.name"]).lower()
        if qn:
            if first(x["dns.flags.response"]) in ("1", "True", "true"):
                for ip in (x["dns.a"] + "," + x["dns.aaaa"]).split(","):
                    if ip:
                        cap.dns_ans[(dst, ip)].append((t, qn))
                if first(x["dns.flags.rcode"]) == "3":
                    k = (dst, qn)
                    e = cap.nx.setdefault(k, {"n": 0, "t": t, "frame": fn})
                    e["n"] += 1
            else:
                cap.dns_q_by_client[src] += 1
                e = cap.dns_q.setdefault(qn, {"n": 0, "clients": Counter(), "t": t, "frame": fn, "server": dst})
                e["n"] += 1
                e["clients"][src] += 1

        # HTTP
        meth = first(x["http.request.method"])
        if meth:
            host = first(x["http.host"])
            cap.http_reqs[fn] = {"frame": fn, "t": t, "src": src, "sport": sp if proto else "", "dst": dst,
                                 "dport": dp if proto else "", "stream": stream, "host": host, "method": meth,
                                 "uri": first(x["http.request.uri"]), "ua": first(x["http.user_agent"]),
                                 "clen": first(x.get("http.content_length", "")),  # request body size
                                 "pid": fpid.get(fn) if fpid else None}
            if flow is not None and not flow["host"]:
                flow["host"] = host
        code = first(x["http.response.code"])
        if code:
            rq = first(x["http.request_in"])
            if rq.isdigit():
                cap.http_resp[int(rq)] = {"frame": fn, "t": t, "code": code,
                                          "ctype": first(x["http.content_type"]).lower(),
                                          "clen": first(x.get("http.content_length", ""))}

        # TLS client hello
        if "1" in x["tls.handshake.type"].split(","):
            sni = first(x["tls.handshake.extensions_server_name"]).lower()
            ja3 = first(x.get("tls.handshake.ja3", ""))
            cap.tls.append({"t": t, "frame": fn, "src": src, "dst": dst, "dport": dp if proto else "",
                            "sni": sni, "ja3": ja3, "stream": stream})
            if flow is not None:
                flow["sni"] = sni or flow["sni"]
                flow["ja3"] = ja3 or flow["ja3"]
    return cap


def finalize_flows(cap):
    out = []
    dns_times = {k: [t for t, _ in v] for k, v in cap.dns_ans.items()}
    for f in cap.flows.values():
        s, sp, d, dp = f["syn"] or f["first"]
        if not f["syn"] and sp < 1024 <= dp:
            s, sp, d, dp = d, dp, s, sp
        dom, dsrc = "", ""
        if f["sni"]:
            dom, dsrc = f["sni"], "TLS SNI"
        elif f["host"] and not re.fullmatch(r"[\d.]+(:\d+)?", f["host"]):
            dom, dsrc = host_only(f["host"]).lower(), "HTTP Host"
        else:
            lst = cap.dns_ans.get((s, d))
            if lst:
                i = bisect.bisect_right(dns_times[(s, d)], f["t0"]) - 1
                if i >= 0:
                    dom, dsrc = lst[i][1], "DNS answer"
        out.append({"proto": f["proto"], "cip": s, "cport": sp, "sip": d, "sport": dp,
                    "c2s": f["pb"][(s, sp)], "s2c": f["pb"][(d, dp)], "n": f["n"], "t0": f["t0"],
                    "t1": f["t1"], "frame": f["frame"], "stream": f["stream"], "bursts": f["bursts"],
                    "dom": dom, "dsrc": dsrc, "ja3": f["ja3"],
                    "pid": f["pids"].most_common(1)[0][0] if f["pids"] else None})
    out.sort(key=lambda z: z["t0"])
    return out


def fetch_bodies(pcap, frames, outdir):
    """Second, targeted pass: fetch the bodies of a few HTTP responses by frame number."""
    res = {}
    if not frames:
        return res
    flt = "frame.number in {" + " ".join(str(f) for f in sorted(frames)) + "}"
    # http.file_data is a byte field in newer tshark but a text field (cut at the first zero byte) in 3.x;
    # media.type always carries the raw body as bytes for non-text content, so ask for both.
    def unhex(v):
        v = v.replace(",", "").replace(":", "")
        if v and len(v) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", v):
            return bytes.fromhex(v)
        return None
    try:
        for fn, fd, mt, dd in tshark_rows(pcap, flt, ["frame.number", "http.file_data", "media.type", "data.data"]):
            if not fn.isdigit():
                continue
            data = unhex(mt) or unhex(dd) or unhex(fd)
            if data is None and fd:
                data = fd.encode("utf-8", "replace")  # text body shown as text by older tshark
            if data:
                res[int(fn)] = data
    except RuntimeError:
        pass
    return res


def dur_txt(sec):
    sec = int(round(sec))
    if sec < 60:
        return f"+{sec}s"
    if sec < 3600:
        return f"+{sec // 60}m {sec % 60:02d}s"
    return f"+{sec // 3600}h {sec % 3600 // 60:02d}m"


def build_chains(cap, flows, objs, findings, noisy):
    """Link each host's later activity to a starting point, with the reason for every link."""
    out = []
    starts = {}  # host -> (time, label, server, frame, file name)
    for fn, ob in objs.items():
        rq = cap.http_reqs.get(fn)
        if not rq or ob["kind"] not in ("exe", "dll", "elf", "script", "zip"):
            continue
        h = rq["src"]
        if h not in starts or rq["t"] < starts[h][0]:
            starts[h] = (rq["t"], f"downloaded '{ob['name']}' from {ep(rq['dst'], rq['dport'])}, file type: "
                                  f"{ob['label']}",
                         rq["dst"], ob["rframe"], ob["name"], rq.get("pid"))
    for f in sorted(findings, key=lambda z: z["t"]):
        h = f["client"]
        if h and internal(h) and h not in starts:
            starts[h] = (f["t"], "its first entry in Suspicious Findings", None, None, None, None)
    for h, (t0, label, srv, sframe, fname, spid) in sorted(starts.items(), key=lambda z: z[1][0]):
        rows = [{"t": t0, "dt": "start", "text": label[0].upper() + label[1:], "why": "Starting point", "pid": spid,
                 "flt": f"frame.number == {sframe}" if sframe else f"{addr_f(h)} == {h}"}]
        # destinations this host had already used before the starting point
        before = {(f["sip"], f["sport"]) for f in flows if f["cip"] == h and f["t0"] < t0}
        seen = {}
        for f in sorted((f for f in flows if f["cip"] == h and f["t0"] > t0), key=lambda z: z["t0"]):
            if special(f["sip"]) or noisy(f["dom"]):
                continue
            key = (f["sip"], f["sport"])
            same_srv = srv is not None and f["sip"] == srv
            new = key not in before
            odd = f["sport"] not in STD_PORTS
            if not (same_srv or (new and (odd or internal(f["sip"])))):
                continue  # ordinary new web traffic stays out of the chain
            name = f" ({f['dom']})" if f["dom"] else ""
            text = (f"Connected to {ep(f['sip'], f['sport'])}{name} ({f['proto']}), sent {hb(f['c2s'])}, "
                    f"received {hb(f['s2c'])}.")
            if same_srv:
                why = f"Same server that delivered '{fname}'"
            elif key in seen:
                why = f"Same new destination as at {ts(seen[key])[11:]}"
            else:
                why = "First time this host contacted this destination in the capture"
                if internal(f["sip"]):
                    why += " (another internal host, uncommon port)" if odd else " (another internal host)"
                elif odd:
                    why += " (uncommon port)"
            seen.setdefault(key, f["t0"])
            rows.append({"t": f["t0"], "dt": dur_txt(f["t0"] - t0), "text": text, "why": why, "to": ep(f["sip"], f["sport"]),
                         "pid": f.get("pid"),
                         "flt": (f"tcp.stream == {f['stream']}" if f["proto"] == "TCP" and str(f["stream"]) != ""
                                 else pair_filter(h, f["sip"], f["proto"], f["sport"]))})
        # HTTP requests (POST etc.) to the same server, and other findings of this host
        for fn, rq in sorted(cap.http_reqs.items()):
            if rq["src"] == h and rq["t"] > t0 and srv and rq["dst"] == srv and fn != sframe:
                rows.append({"t": rq["t"], "dt": dur_txt(rq["t"] - t0),
                             "text": f"HTTP {rq['method']} {short(rq['uri'])} to {ep(rq['dst'], rq['dport'])}.",
                             "why": f"Same server that delivered '{fname}'", "flt": f"frame.number == {fn}",
                             "pid": rq.get("pid")})
        listed = {r["flt"] for r in rows}
        covered = {r.get("to") for r in rows}  # destinations already shown as connections
        for f in findings:
            if f["client"] == h and f["t"] > t0 and f["flt"] not in listed and f["to"] not in covered:
                rows.append({"t": f["t"], "dt": dur_txt(f["t"] - t0), "text": f["text"],
                             "why": "Also listed in Suspicious Findings", "flt": f["flt"]})
        rows.sort(key=lambda r: r["t"])
        if len(rows) > 1:
            out.append((h, label, rows))
    return out


# ───────────────────────── report model ─────────────────────────
class Report:
    def __init__(self):
        self.sections, self.findings, self.iocs = [], [], {}

    def sec(self, title):
        self.sections.append((title, []))
        return self.sections[-1][1]

    def add(self, sev, t, text, frm, to, flt, mitre="", ioc=(), client="", proc=""):
        self.findings.append({"sev": sev, "t": t, "text": text, "frm": frm, "to": to, "flt": flt, "mitre": mitre,
                              "client": client or frm, "proc": proc})
        if sev in ("High", "Medium"):
            for typ, val, ctx in ioc:
                self.iocs.setdefault((typ, val), (t, client, ctx))


def main():
    ap = argparse.ArgumentParser(prog="wirebrief",
                                 description="WireBrief: from raw PCAP to analyst-ready report, powered by tshark.")
    ap.add_argument("pcap")
    ap.add_argument("-o", "--out", default=None, help="output folder (default: a new folder per run)")
    ap.add_argument("--allowlist", default="allowlist.txt")
    ap.add_argument("--ipv6", action="store_true", help="also analyze IPv6 traffic (off by default)")
    a = ap.parse_args()
    if not shutil.which("tshark"):
        sys.exit("tshark was not found in PATH.")
    pcap = a.pcap
    out = Path(a.out) if a.out else Path(f"report_{Path(pcap).stem}_{datetime.now():%Y%m%d_%H%M%S}")
    if out.exists():  # clear only our own previous outputs so evidence never mixes between runs
        for n in ("report.html", "report.md"):
            (out / n).unlink(missing_ok=True)
        shutil.rmtree(out / "raw", ignore_errors=True)
    (out / "raw" / "extracted").mkdir(parents=True, exist_ok=True)

    al = Path(a.allowlist)
    if not al.exists():
        al.write_text("# Allowlist: a domain that equals or ends with one of these is treated as noise.\n"
                      "# One suffix per line.\n" + "\n".join(ALLOW_DOMAINS) + "\n", encoding="utf-8")
    allow = [x.strip().lower() for x in al.read_text(encoding="utf-8").splitlines()
             if x.strip() and not x.startswith("#")]

    def noisy(d):
        d = (d or "").lower()
        return bool(d) and any(d == s or d.endswith("." + s) for s in allow)

    print("[1/4] reading the capture with tshark (single pass) ..."); sys.stdout.flush()
    optional = supported_optional(pcap)
    procs, fpid = read_process_info(pcap)
    cap = collect(pcap, a.ipv6, optional, fpid)
    flows = finalize_flows(cap)

    print("[2/4] fetching candidate downloads ...")
    cands = []
    for fn, rq in cap.http_reqs.items():
        rs = cap.http_resp.get(fn)
        if not rs or rs["code"] not in ("200", "206"):
            continue
        uri = rq["uri"].split("?")[0]
        if EXEC_EXT.search(uri) or ARCH_EXT.search(uri) or WEB_EXT.search(uri) or any(k in rs["ctype"] for k in CT_SUS):
            clen = rs["clen"]
            if clen.isdigit() and int(clen) > 100_000_000:
                continue
            cands.append((0 if EXEC_EXT.search(uri) else 1, rs["frame"], fn))
    cands.sort()
    cands = cands[:300]
    posts = [fn for fn, rq in cap.http_reqs.items() if rq["method"] == "POST"
             and not internal(rq["dst"]) and not special(rq["dst"])][:300]
    bodies = fetch_bodies(pcap, [c[1] for c in cands] + posts, out)
    post_info = {}  # POST frame -> short plain description of what was sent
    for fn in posts:
        b = bodies.get(fn)
        if b:
            post_info[fn] = readability(b)
    objs = {}
    for _, rframe, rqf in cands:
        data = bodies.get(rframe)
        if not data:
            continue
        rq = cap.http_reqs[rqf]
        label, kind = identify(data)
        name = re.sub(r"[^A-Za-z0-9._-]", "_", rq["uri"].split("?")[0].rsplit("/", 1)[-1] or "index")[:80]
        # ".bin" is added so an extracted program can never be started by a double-click
        path = out / "raw" / "extracted" / f"frame{rframe}_{name}.bin"
        path.write_bytes(data)
        objs[rqf] = {"name": name or "index", "label": label, "kind": kind, "size": len(data),
                     "sha": sha256_bytes(data), "rframe": rframe, "path": path}

    print("[3/4] analysing ..."); sys.stdout.flush()

    def pname(pid):
        if pid is None:
            return ""
        i = procs.get(pid)
        return f"{i.get('name', '?')} (PID {pid})" if i else f"PID {pid}"
    R = Report()
    host_domain = {}  # (client, server ip) -> domain, for allowlist checks on non-flow data
    for f in flows:
        if f["dom"]:
            host_domain[(f["cip"], f["sip"])] = f["dom"]

    # ===== findings =====
    # servers that delivered a verified program (used to link later activity with the same server)
    served = {}
    for fn0, ob0 in objs.items():
        if ob0["kind"] in ("exe", "dll", "elf") and fn0 in cap.http_reqs:
            r0 = cap.http_reqs[fn0]
            if r0["dst"] not in served or r0["t"] < served[r0["dst"]][1]:
                served[r0["dst"]] = (ob0["name"], r0["t"])
    # IP -> domain names seen for it in this capture (HTTP Host / TLS SNI / flows)
    ip_names = defaultdict(set)
    for f0 in flows:
        if f0["dom"]:
            ip_names[f0["sip"]].add(f0["dom"])
    for r0 in cap.http_reqs.values():
        if r0["host"] and not re.fullmatch(r"[\d.]+(:\d+)?", r0["host"]):
            ip_names[r0["dst"]].add(host_only(r0["host"]))
    # -- internal conversations on non-standard ports
    grp = {}
    for f in flows:
        if internal(f["cip"]) and internal(f["sip"]) and f["sport"] not in STD_PORTS:
            g = grp.setdefault((f["cip"], f["sip"], f["sport"], f["proto"]),
                               {"n": 0, "c2s": 0, "s2c": 0, "t0": f["t0"], "t1": f["t1"], "stream": f["stream"],
                                "frame": f["frame"]})
            g["n"] += cn(f); g["c2s"] += f["c2s"]; g["s2c"] += f["s2c"]; g["t1"] = max(g["t1"], f["t1"])
    internal_odd = grp
    for (c, s, p, pr), g in grp.items():
        sev = "Low" if p >= 49152 else "Medium"
        text = (f"{c} connected to {s} on port {p} ({pr}) {g['n']} time{'s' if g['n'] > 1 else ''}, "
                f"sending {hb(g['c2s'])} and receiving {hb(g['s2c'])}. This port is not a common service port.")
        R.add(sev, g["t0"], text, c, ep(s, p), pair_filter(c, s, pr, p), "T1571",
              ioc=[("IP (internal)", s, f"server on port {p}")], client=c)

    # -- large uploads (per client and server, payload bytes only)
    up = {}
    for f in flows:
        if internal(f["sip"]) or special(f["sip"]) or noisy(f["dom"]):
            continue
        g = up.setdefault((f["cip"], f["sip"]), {"c2s": 0, "s2c": 0, "t0": f["t0"], "dom": f["dom"],
                                                 "port": f["sport"], "proto": f["proto"], "n": 0})
        g["c2s"] += f["c2s"]; g["s2c"] += f["s2c"]; g["n"] += cn(f)
        g["dom"] = g["dom"] or f["dom"]
    for (c, s), g in up.items():
        if g["c2s"] >= 1_000_000 and g["c2s"] > 3 * g["s2c"]:
            sev = "High" if g["c2s"] >= 10_000_000 else "Medium"
            name = f" ({g['dom']})" if g["dom"] else ""
            text = (f"{c} sent {hb(g['c2s'])} to {s}{name} and received only {hb(g['s2c'])} back "
                    f"({g['n']} connection{'s' if g['n'] > 1 else ''}). This is a large upload to an outside host.")
            if s in served and served[s][1] <= g["t0"]:
                sev = "High"
                text += f" This is the same server that delivered '{served[s][0]}' at {ts(served[s][1])[11:]}."
            R.add(sev, g["t0"], text, c, ep(s, g["port"]), pair_filter(c, s), "T1048",
                  ioc=[("IP", s, "large upload")], client=c)

    # -- HTTP requests: downloads, scripts, direct IPs, POSTs, user agents
    seen_keys, ua_seen = set(), {}
    for fn, rq in sorted(cap.http_reqs.items()):
        rs = cap.http_resp.get(fn)
        ob = objs.get(fn)
        uri = rq["uri"]
        path = uri.split("?")[0]
        name = path.rsplit("/", 1)[-1] or path
        c, s, host = rq["src"], rq["dst"], rq["host"]
        site = f"{host} ({ep(s, rq['dport'])})" if host and host_only(host) != s else ep(s, rq["dport"])
        flt = f"frame.number == {fn}"
        frm, to = c, ep(s, rq["dport"])
        is_exec = bool(EXEC_EXT.search(path))
        code = rs["code"] if rs else None
        if is_exec or (ob and ob["kind"] in ("exe", "dll", "elf")):
            k = ("dl", c, host, path, code)
            if k not in seen_keys:
                seen_keys.add(k)
                if ob and ob["kind"] in ("exe", "dll", "elf"):
                    text = (f"{c} downloaded '{name}' from {site}. File type: {ob['label']}, {hb(ob['size'])}, "
                            f"SHA-256 {ob['sha'][:12]}…")
                    R.add("High", rq["t"], text, c, to, f"frame.number == {ob['rframe']}", "T1105",
                          ioc=[("URL", f"hxxp://{host or s}{path}", "program download"), ("SHA256", ob["sha"], name)],
                          client=c)
                elif ob and code in ("200", "206"):
                    text = (f"{c} downloaded '{name}' from {site}, but the content is not a real program "
                            f"({ob['label']}).")
                    R.add("Low", rq["t"], text, c, to, flt)
                elif code in ("200", "206"):
                    text = f"{c} downloaded '{name}' from {site}. The file content could not be checked."
                    R.add("Medium", rq["t"], text, c, to, flt, "T1105",
                          ioc=[("URL", f"hxxp://{host or s}{path}", "download")], client=c)
                elif code:
                    text = f"{c} requested '{name}' from {site}, but the server answered {code}, so no file was received."
                    R.add("Low", rq["t"], text, c, to, flt)
                else:
                    text = f"{c} requested '{name}' from {site}. No answer was seen in this capture."
                    R.add("Low", rq["t"], text, c, to, flt)
        elif WEB_EXT.search(path):
            k = ("web", c, host, path)
            if k not in seen_keys:
                seen_keys.add(k)
                st = f"server answered {code}" if code else "no answer seen"
                R.add("Low", rq["t"], f"{c} requested the script '{path}' on {site} ({rq['method']}, {st}).",
                      c, to, flt)
        outside = not internal(s) and not special(s)
        direct = bool(re.fullmatch(r"[\d.]+(:\d+)?", host or "")) and outside
        post = rq["method"] == "POST" and outside
        if direct or post:
            k = ("ipost", c, host, path, rq["method"])
            if k not in seen_keys:
                seen_keys.add(k)
                sev, mitre = ("Medium" if direct else "Low"), ""
                size = f", sending {hb(int(rq['clen']))}" if rq["clen"].isdigit() and int(rq["clen"]) else ""
                if fn in post_info:
                    size += f" of {post_info[fn]}"
                if direct:
                    text = (f"{c} made an unencrypted {rq['method']} request straight to the IP address {host} "
                            f"(no domain name in the request): {short(path)}{size}.")
                    mitre = "T1071.001"
                else:
                    text = f"{c} sent an unencrypted POST to {site}: {short(path)}{size}."
                if post:
                    mitre = "T1041"
                    if sev == "Low" and size:
                        sev = "Medium"
                nm = sorted(ip_names.get(s, ()))
                if direct and nm:
                    text += f" This IP was also seen as {', '.join(nm[:2])} in this capture."
                if s in served and served[s][1] <= rq["t"] and (post or direct):
                    sev = "High" if post else sev
                    text += f" This is the same server that delivered '{served[s][0]}' at {ts(served[s][1])[11:]}."
                R.add(sev, rq["t"], text, c, to, flt, mitre,
                      ioc=[("IP", s, "sends data to this server")] if sev in ("High", "Medium") else (), client=c)
        if rq["ua"] and SCRIPT_UA.search(rq["ua"]):
            ua_seen.setdefault((c, rq["ua"]), (rq, to, flt))
    for (c, ua), (rq, to, flt) in ua_seen.items():
        R.add("Low", rq["t"], f"{c} used an unusual browser identity (User-Agent): {short(ua)}.", c, to, flt, "T1071.001")

    # -- DNS: failed lookups, random-looking names, watchlist
    nx_by_client = defaultdict(list)
    for (c, name), e in cap.nx.items():
        nx_by_client[c].append((name, e))
    for c, lst in nx_by_client.items():
        failed = sum(e["n"] for _, e in lst)
        total = max(cap.dns_q_by_client.get(c, 0), failed)
        if failed >= 10 and failed / total >= 0.3:
            ex = ", ".join(n for n, _ in lst[:3])
            t0 = min(e["t"] for _, e in lst)
            R.add("Medium" if failed >= 50 else "Low", t0,
                  f"{c} had {failed} failed DNS lookups ({failed * 100 // total}% of its DNS queries). Examples: {ex}.",
                  c, "DNS server", f"dns.flags.rcode == 3 && {addr_f(c)} == {c}", "T1568.002")
    rnd = defaultdict(list)
    for name, e in cap.dns_q.items():
        lab = name.split(".")[0]
        if name.lower().endswith((".local", ".arpa")) or special(e["server"]):
            continue
        if not noisy(name) and (len(name) > 50 or (len(lab) >= 12 and entropy(lab) > 3.6)):
            for c in e["clients"]:
                rnd[c].append((name, e))
    for c, lst in rnd.items():
        ex = [n for n, _ in lst[:5]]
        t0 = min(e["t"] for _, e in lst)
        flt = "dns.qry.name in {" + " ".join(f'"{n}"' for n in ex) + "}"
        R.add("Low", t0, f"{c} asked for {len(lst)} domain name{'s' if len(lst) > 1 else ''} that look randomly "
              f"generated. Examples: {', '.join(short(n, 40) for n in ex)}.", c, lst[0][1]["server"], flt, "T1568")
    watch_seen = {}
    def watched(d):
        return any(d == w or d.endswith("." + w) for w in WATCH)
    for name, e in cap.dns_q.items():
        if watched(name):
            for c in e["clients"]:
                watch_seen.setdefault((c, name), (e["t"], f'dns.qry.name == "{name}"', e["server"]))
    for h in cap.tls:
        if h["sni"] and watched(h["sni"]):
            watch_seen.setdefault((h["src"], h["sni"]), (h["t"], f'tls.handshake.extensions_server_name == "{h["sni"]}"',
                                                         ep(h["dst"], h["dport"])))
    for (c, d), (t, flt, to) in watch_seen.items():
        R.add("Low", t, f"{c} contacted {d}, a service often used to share or host files or tunnel traffic.",
              c, to, flt, "T1102")

    # -- beaconing (per client, server, port)
    ev = defaultdict(list)
    meta = {}
    for f in flows:
        if noisy(f["dom"]) or special(f["sip"]):
            continue
        k = (f["cip"], f["sip"], f["sport"], f["proto"])
        if f["proto"] == "UDP":
            if f["sport"] in UDP_SKIP:
                continue
            ev[k] += f["bursts"]
        else:
            ev[k].append(f["t0"])
        meta.setdefault(k, f)
    beacons = []
    for k, tl in ev.items():
        if len(tl) < 6:
            continue
        tl.sort()
        iv = [b - a for a, b in zip(tl, tl[1:])]
        m = statistics.mean(iv)
        cv = statistics.pstdev(iv) / m if m else 9
        if m >= 3 and cv < 0.25:
            c, s, p, pr = k
            f = meta[k]
            beacons.append((k, tl, m, cv))
            how = "very regular" if cv < 0.1 else "fairly regular"
            name = f" ({f['dom']})" if f["dom"] else ""
            sev = "Low" if internal(s) else "Medium"
            R.add(sev, tl[0], f"{c} connected to {s}{name} on port {p} ({pr}) {len(tl)} times, about once every "
                  f"{m:.0f} seconds ({how}), from {ts(tl[0])[11:]} to {ts(tl[-1])[11:]}.",
                  c, ep(s, p), pair_filter(c, s, pr, p), "T1071",
                  ioc=[("IP", s, "regular connections")] if not internal(s) else (), client=c)

    # -- process information (only when the capture carries it, e.g. Wireshark 5 --process-info)
    proc_flows = defaultdict(list)  # pid -> flows mainly owned by that process
    for f in flows:
        if f.get("pid") is not None:
            proc_flows[f["pid"]].append(f)
    dl_names = {}  # downloaded file name (lower case) -> (time, frame, server)
    for fn0, ob0 in objs.items():
        r0 = cap.http_reqs.get(fn0)
        if r0:
            dl_names.setdefault(ob0["name"].lower(), (r0["t"], ob0["rframe"], ep(r0["dst"], r0["dport"])))
    for rq0 in cap.http_reqs.values():
        nm0 = rq0["uri"].split("?")[0].rsplit("/", 1)[-1].lower()
        if nm0 and EXEC_EXT.search(nm0):
            dl_names.setdefault(nm0, (rq0["t"], rq0["frame"], ep(rq0["dst"], rq0["dport"])))

    def parent_txt(i):
        pp = i.get("ppid")
        if pp is None:
            return "unknown parent"
        return pname(pp) if pp in procs else f"PID {pp} (not in capture)"

    pid_frames = defaultdict(list)
    for fr0, p0 in fpid.items():
        pid_frames[p0].append(fr0)

    def proc_filter(pid):
        """A filter that works in every Wireshark version: the process's TCP streams, else its frames."""
        st = sorted({int(f["stream"]) for f in proc_flows.get(pid, []) if f["proto"] == "TCP"
                     and str(f["stream"]).isdigit() and not special(f["sip"])})
        if st:
            return "tcp.stream in {" + " ".join(map(str, st[:60])) + "}"
        frs = sorted(pid_frames.get(pid, []))[:60]
        return "frame.number in {" + " ".join(map(str, frs)) + "}" if frs else ""

    def proc_host(pid):
        c = Counter(f["cip"] for f in proc_flows.get(pid, []))
        return c.most_common(1)[0][0] if c else ""

    for pid, i in sorted(procs.items()):
        nm, path = i.get("name", ""), (i.get("path") or i.get("cmd") or "")
        st0 = i.get("start")
        # ignore multicast/broadcast and connections that began before the process existed
        fl0 = sorted((f for f in proc_flows.get(pid, []) if not special(f["sip"])
                      and (st0 is None or f["t0"] >= st0 - 1)), key=lambda z: z["t0"])
        host = proc_host(pid)
        t_first = fl0[0]["t0"] if fl0 else (i.get("start") or cap.t0 or 0)
        pflt = proc_filter(pid)
        low = path.lower().replace("/", "\\") if "\\" in path else path.lower()
        if any(d in low for d in USER_DIRS) and fl0:
            dests = list(dict.fromkeys(ep(f["sip"], f["sport"]) for f in fl0))
            text = (f"{nm} (PID {pid}) ran from {path} and made {len(fl0)} connection{'s' if len(fl0) > 1 else ''} "
                    f"({', '.join(dests[:4])}{'…' if len(dests) > 4 else ''}). It was started by {parent_txt(i)}"
                    f"{' at ' + ts(i['start'])[11:] if i.get('start') else ''}.")
            if nm.lower() in dl_names:
                dt0, dfr, dsrv = dl_names[nm.lower()]
                text += f" A file with the same name was downloaded from {dsrv} at {ts(dt0)[11:]} (frame {dfr})."
            R.add("High", t_first, text, host or "-", dests[0], pflt, "T1204.002", client=host, proc=pname(pid))
        if nm.lower() in SHELLS and i.get("cmd") and len(i["cmd"].split()) > 1:
            text = (f"{nm} (PID {pid}) was running with this command line: {i['cmd']} "
                    f"It was started by {parent_txt(i)}.")
            R.add("Medium", t_first, text, host or "-", ep(fl0[0]["sip"], fl0[0]["sport"]) if fl0 else "-", pflt,
                  "T1059", client=host, proc=pname(pid))
    # the same destination used by different processes over time
    dst_procs = defaultdict(list)
    for f in sorted(flows, key=lambda z: z["t0"]):
        if f.get("pid") is None or special(f["sip"]) or noisy(f["dom"]):
            continue
        k = (f["cip"], f["sip"], f["sport"])
        if not dst_procs[k] or dst_procs[k][-1][0] != f["pid"]:
            dst_procs[k].append((f["pid"], f["t0"]))
    user_pids = {pid for pid, i in procs.items()
                 if any(d in (i.get("path") or "").lower() for d in USER_DIRS)}
    for (c, sv, sp), seq in dst_procs.items():
        pids = list(dict.fromkeys(p for p, _ in seq))
        if len(pids) < 2 or not (sp not in STD_PORTS or sv in served):
            continue
        steps = "; then ".join(f"{pname(p)} from {ts(t)[11:]}" for p, t in seq)
        R.add("High" if set(pids) & user_pids else "Medium", seq[1][1],
              f"{c} talked to {ep(sv, sp)} from different processes over time: {steps}. When a different "
              f"process takes over the same destination, code may have been moved into that process.",
              c, ep(sv, sp), pair_filter(c, sv, None, None) + f" && tcp.port == {sp}", "T1055", client=c,
              proc=", ".join(pname(p) for p in pids))
    # web requests to a server that delivered a program, made by a different process than the download
    for fn0, rq0 in sorted(cap.http_reqs.items()):
        if rq0.get("pid") is None or rq0["dst"] not in served:
            continue
        first_dl = next((r for r in cap.http_reqs.values() if r["dst"] == rq0["dst"] and r["t"] <= rq0["t"]
                         and r.get("pid") is not None), None)
        if first_dl and first_dl.get("pid") != rq0["pid"]:
            extra = (f" It was sent by {pname(rq0['pid'])}, while the program from this server was downloaded by "
                     f"{pname(first_dl.get('pid'))}.")
            same = [fd for fd in R.findings if fd["flt"] == f"frame.number == {fn0}"]
            if same:  # add to the existing finding instead of repeating the same request
                same[0]["text"] += extra
                same[0]["proc"] = pname(rq0["pid"])
            else:
                R.add("High", rq0["t"], f"{rq0['src']} sent HTTP {rq0['method']} {short(rq0['uri'])} to "
                      f"{ep(rq0['dst'], rq0['dport'])}." + extra, rq0["src"], ep(rq0["dst"], rq0["dport"]),
                      f"frame.number == {fn0}", "T1055", client=rq0["src"], proc=pname(rq0["pid"]))
    # fill the process column for every finding
    for fd in R.findings:
        if fd.get("proc"):
            continue
        m = re.fullmatch(r"frame\.number == (\d+)", fd["flt"])
        if m and int(m.group(1)) in fpid:
            fd["proc"] = pname(fpid[int(m.group(1))])
            continue
        names = [pname(f["pid"]) for f in flows if f.get("pid") is not None and f["cip"] == fd["frm"]
                 and ep(f["sip"], f["sport"]) == fd["to"]]
        fd["proc"] = ", ".join(dict.fromkeys(names))

    # ===== sections =====
    s = R.sec("1. Case Information & Evidence Integrity")
    s.append(("t", ["Field", "Value"], [
        ["File name", Path(pcap).name], ["File size", hb(Path(pcap).stat().st_size)],
        ["SHA256", sha256_file(pcap)],
        ["Analysis date (UTC)", datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")],
        ["Tool", run(["tshark", "--version"]).splitlines()[0]],
        ["IPv6", "analyzed" if a.ipv6 else f"not analyzed ({cap.v6_skipped:,} IPv6 packets skipped; use --ipv6)"
         if cap.v6_skipped else "not analyzed (none seen)"],
        ["Report folder", str(out)]]))
    s.append(("p", "The input file was only read, never modified. Everything extracted from it was written to a "
                   "fresh folder created for this run, so evidence from earlier runs cannot mix in."))
    sum_idx = len(R.sections)
    R.sec("")

    s = R.sec("3. Capture Overview")
    dur = (cap.t1 or 0) - (cap.t0 or 0)
    s.append(("t", ["Item", "Value"], [
        ["First packet (UTC)", ts(cap.t0 or 0)], ["Last packet (UTC)", ts(cap.t1 or 0)],
        ["Duration", f"{dur:.1f} seconds"], ["Packets analyzed", f"{cap.frames:,}"], ["Size", hb(cap.bytes)],
        ["Connections (flows)", f"{len(flows):,}"]]))
    s.append(("p", "Protocol distribution (top-most protocol per packet):"))
    s.append(("t", ["Protocol", "Packets", "Bytes", "%"],
              [[p, (f"{c:,}", c), (hb(cap.pbytes[p]), cap.pbytes[p]), f"{c / max(cap.frames, 1) * 100:.1f}"]
               for p, c in cap.protos.most_common(15)]))

    s = R.sec("4. Internal Hosts & Conversations")
    ips = {ip for ip in list(cap.sent) + list(cap.recv) if internal(ip)}
    peers = defaultdict(set)
    for f in flows:
        peers[f["cip"]].add(f["sip"]); peers[f["sip"]].add(f["cip"])
    s.append(("p", "Private hosts seen in the capture:"))
    s.append(("t", ["Host", "Sent", "Received", "Distinct peers"],
              [[ip, (hb(cap.sent[ip]), cap.sent[ip]), (hb(cap.recv[ip]), cap.recv[ip]),
                (str(len(peers[ip])), len(peers[ip]))] for ip in sorted(ips, key=lambda x: -(cap.sent[x] + cap.recv[x]))]))
    g4 = {}
    for f in flows:
        if internal(f["cip"]) and internal(f["sip"]):
            g = g4.setdefault((f["cip"], f["sip"], f["sport"], f["proto"]),
                              {"n": 0, "c2s": 0, "s2c": 0, "t0": f["t0"], "frame": f["frame"]})
            g["n"] += cn(f); g["c2s"] += f["c2s"]; g["s2c"] += f["s2c"]; g["t0"] = min(g["t0"], f["t0"])
    s.append(("p", "Internal conversations (host to host), grouped by client, server and port. Client = the side that "
                   "opened the connection (first SYN); server = the side listening on the port. Bytes are payload only."))
    s.append(("t", ["Client", "Server", "Server port", "Proto", "Connections", "Client → Server", "Server → Client",
                    "First seen (UTC)", "First frame"],
              [[c, sv, (str(p), p, "hi" if p not in STD_PORTS and p < 49152 else ""), pr, (str(g["n"]), g["n"]),
                (hb(g["c2s"]), g["c2s"]), (hb(g["s2c"]), g["s2c"]), ts(g["t0"]), (str(g["frame"]), g["frame"])]
               for (c, sv, p, pr), g in sorted(g4.items(), key=lambda z: z[1]["t0"])]))

    s = R.sec("5. Top External Destinations (grouped by IP and domain)")
    ext, inbound = {}, {}
    for f in flows:
        if special(f["sip"]) or special(f["cip"]):
            continue
        if not internal(f["sip"]) and internal(f["cip"]):
            g = ext.setdefault((f["sip"], f["dom"], f["proto"]),
                               {"n": 0, "c2s": 0, "s2c": 0, "t0": f["t0"], "ports": Counter(), "clients": Counter()})
            g["n"] += cn(f); g["c2s"] += f["c2s"]; g["s2c"] += f["s2c"]; g["t0"] = min(g["t0"], f["t0"])
            g["ports"][f["sport"]] += 1; g["clients"][f["cip"]] += 1
        elif not internal(f["cip"]) and internal(f["sip"]):
            g = inbound.setdefault((f["cip"], f["sip"], f["sport"], f["proto"]), {"n": 0, "c2s": 0, "s2c": 0, "t0": f["t0"]})
            g["n"] += cn(f); g["c2s"] += f["c2s"]; g["s2c"] += f["s2c"]; g["t0"] = min(g["t0"], f["t0"])
    s.append(("p", "An IP can repeat in raw conversation lists because every connection is one row and browsers open "
                   "many in parallel. Here they are grouped: one row per server IP and domain, with the connection count."))
    main_rows, noise_rows = [], []
    hd = ["Server IP", "Domain", "Port", "Proto", "Connections", "Contacted by", "Sent", "Received", "First seen (UTC)"]
    for (ip, dom, pr), g in sorted(ext.items(), key=lambda z: -(z[1]["c2s"] + z[1]["s2c"])):
        cl = [c for c, _ in g["clients"].most_common(3)]
        by = ", ".join(cl) + (f" +{len(g['clients']) - 3}" if len(g["clients"]) > 3 else "")
        ports = ", ".join(str(p) for p, _ in g["ports"].most_common(3))
        row = [ip, dom or "-", ports, pr, (str(g["n"]), g["n"]), by, (hb(g["c2s"]), g["c2s"]), (hb(g["s2c"]), g["s2c"]),
               ts(g["t0"])]
        (noise_rows if noisy(dom) else main_rows).append(row)
    s.append(("t", hd, main_rows))
    s.append(("d", f"Known noise (ads/CDN/OCSP): {len(noise_rows)} rows", hd, noise_rows))
    if inbound:
        s.append(("p", "Connections started by an outside host toward an internal host:"))
        s.append(("t", ["Outside host", "Internal host", "Port", "Proto", "Connections", "Sent", "Received",
                        "First seen (UTC)"],
                  [[c, sv, str(p), pr, (str(g["n"]), g["n"]), (hb(g["c2s"]), g["c2s"]), (hb(g["s2c"]), g["s2c"]),
                    ts(g["t0"])] for (c, sv, p, pr), g in sorted(inbound.items(), key=lambda z: z[1]["t0"])]))

    s = R.sec("6. DNS Analysis")
    s.append(("p", f"Total queries: {sum(e['n'] for e in cap.dns_q.values()):,} across {len(cap.dns_q):,} distinct domains."))
    s.append(("t", ["Domain", "Queries", "Asked by", "First seen (UTC)", "Noise?"],
              [[d, (str(e["n"]), e["n"]), ", ".join(c for c, _ in e["clients"].most_common(3)), ts(e["t"]),
                "yes" if noisy(d) else ""]
               for d, e in sorted(cap.dns_q.items(), key=lambda z: -z[1]["n"])[:100]]))
    if cap.nx:
        s.append(("p", "Failed lookups (NXDOMAIN):"))
        s.append(("t", ["Client", "Domain", "Times", "First seen (UTC)"],
                  [[c, n, (str(e["n"]), e["n"]), ts(e["t"])] for (c, n), e in sorted(cap.nx.items(), key=lambda z: -z[1]["n"])[:100]]))
    s.append(("p", "Long or random-looking domains (after allowlist filtering):"))
    s.append(("t", ["Client", "Domain", "Letters-mix score", "Length"],
              [[c, n, f"{entropy(n.split('.')[0]):.2f}", (str(len(n)), len(n))] for c, lst in rnd.items() for n, _ in lst]))

    s = R.sec("7. HTTP Analysis (cleartext)")
    keep, noise_http = [], Counter()
    for fn, rq in sorted(cap.http_reqs.items()):
        rs = cap.http_resp.get(fn)
        h = rq["host"].lower()
        if "ocsp" in h or noisy(host_only(h)):
            noise_http[rq["host"]] += 1
            continue
        keep.append([(str(fn), fn), ts(rq["t"]), rq["src"], ep(rq["dst"], rq["dport"]), rq["host"], rq["method"],
                     short(rq["uri"], 80), rs["code"] if rs else "no answer", short(rq["ua"], 50)])
    s.append(("p", f"HTTP requests (excluding OCSP and known noise): {len(keep)}. Hidden: {sum(noise_http.values())}."))
    s.append(("t", ["Frame", "Time (UTC)", "Client", "Server", "Host", "Method", "URI", "Answer", "User-Agent"], keep))
    s.append(("d", "Hidden OCSP/noise requests by host", ["Host", "Count"], [[h, (str(c), c)] for h, c in noise_http.most_common()]))

    s = R.sec("8. TLS Analysis (SNI server names)")
    sn = defaultdict(lambda: {"n": 0, "clients": Counter(), "servers": set(), "t": 1e18})
    for h in cap.tls:
        if h["sni"]:
            e = sn[h["sni"]]
            e["n"] += 1; e["clients"][h["src"]] += 1; e["servers"].add(h["dst"]); e["t"] = min(e["t"], h["t"])
    s.append(("t", ["SNI", "Times", "Asked by", "Server IPs", "First seen (UTC)", "Noise?"],
              [[n, (str(e["n"]), e["n"]), ", ".join(c for c, _ in e["clients"].most_common(3)),
                ", ".join(sorted(e["servers"])[:3]), ts(e["t"]), "yes" if noisy(n) else ""]
               for n, e in sorted(sn.items(), key=lambda z: (noisy(z[0]), -z[1]["n"]))]))
    ja = Counter((h["src"], h["ja3"]) for h in cap.tls if h["ja3"])
    if ja:
        s.append(("d", "Client JA3 fingerprints", ["Client", "JA3", "Times"], [[c, j, (str(n), n)] for (c, j), n in ja.most_common(20)]))

    s = R.sec("9. Unusual Internal Connections")
    s.append(("p", "Connections between internal hosts on ports that are not common service ports "
                   "(port 49152 and above is usually a temporary port):"))
    s.append(("t", ["Client", "Server", "Port", "Proto", "Connections", "Client → Server", "Server → Client",
                    "First seen (UTC)", "Wireshark filter"],
              [[c, sv, str(p), pr, (str(g["n"]), g["n"]), (hb(g["c2s"]), g["c2s"]), (hb(g["s2c"]), g["s2c"]), ts(g["t0"]),
                (pair_filter(c, sv, pr, p), pair_filter(c, sv, pr, p), "f")] for (c, sv, p, pr), g in internal_odd.items()]))

    s = R.sec("10. Beaconing Detection")
    s.append(("p", "Method: 6 or more connections from one host to the same destination and port, about 3 seconds "
                   "apart or more, with very similar gaps. Regular timing alone is not proof of malware (updates, "
                   "monitoring and backups look the same), so check each result."))
    s.append(("t", ["Client", "Server", "Port", "Proto", "Connections", "Every (seconds)", "Regularity", "First (UTC)", "Last (UTC)"],
              [[k[0], k[1], str(k[2]), k[3], (str(len(tl)), len(tl)), f"{m:.0f}", "very regular" if cv < 0.1 else "fairly regular",
                ts(tl[0]), ts(tl[-1])] for k, tl, m, cv in beacons]))

    s = R.sec("11. Extracted Files (deduplicated)")
    byhash = {}
    for fn, o in objs.items():
        rq = cap.http_reqs[fn]
        e = byhash.setdefault(o["sha"], {"o": o, "rq": rq, "n": 0})
        e["n"] += 1
    rows, hid = [], []
    for sha, e in sorted(byhash.items(), key=lambda z: z[1]["rq"]["t"]):
        o, rq = e["o"], e["rq"]
        row = [o["name"], o["label"], (hb(o["size"]), o["size"]), f"{rq['host'] or rq['dst']} ({ep(rq['dst'], rq['dport'])})",
               rq["src"], ts(rq["t"]), (str(o["rframe"]), o["rframe"]), (str(e["n"]), e["n"]), sha]
        (hid if o["label"].startswith("Certificate") else rows).append(row)
    hd = ["Name", "Type (checked)", "Size", "From (server)", "To (client)", "Time (UTC)", "Frame", "Copies", "SHA256"]
    s.append(("p", f"{len(byhash)} unique file(s) found in HTTP responses (only likely downloads are examined). "
                   "Each file is tied to the exact request that fetched it."))
    s.append(("t", hd, rows))
    s.append(("d", f"Certificate / OCSP data (hidden): {len(hid)}", hd, hid))

    s = R.sec("12. Suspicious Findings")
    fl = sorted(R.findings, key=lambda z: z["t"])  # in the order they happened
    s.append(("p", "Each finding says who talked to whom, when, and gives a Wireshark display filter that opens "
                   "the evidence (click a filter to copy it). Findings are listed in the order they happened. "
                   "They are leads for the analyst to confirm, not verdicts."))
    if procs:
        s.append(("t", ["Time (UTC)", "What happened", "From", "To", "Process", "Wireshark filter", "ATT&CK"],
                  [[ts(f["t"]), f["text"], f["frm"], f["to"], f.get("proc", ""), (f["flt"], f["flt"], "f"), f["mitre"]]
                   for f in fl]))
    else:
        s.append(("t", ["Time (UTC)", "What happened", "From", "To", "Wireshark filter", "ATT&CK"],
                  [[ts(f["t"]), f["text"], f["frm"], f["to"], (f["flt"], f["flt"], "f"), f["mitre"]] for f in fl]))
    if not fl:
        s.append(("p", "Nothing was flagged by the current rules. That does not mean the capture is clean."))

    s = R.sec("13. Event Chain per Host")
    s.append(("p", "For each host, the events below are linked to a starting point (a file the host downloaded, or "
                   "its first finding). Every row says why it was linked, so you can judge how strong the link is. "
                   "Being later in time does not prove one event caused another; this section shows what happened "
                   "around the starting point, not a verdict."))
    chains = build_chains(cap, flows, objs, R.findings, noisy)
    if not chains:
        s.append(("p", "No host had a starting point (a downloaded file or a finding), so no chain was built."))
    for host, start_label, rows in chains:
        s.append(("p", f"Host {host}. Starting point: {start_label}."))
        if procs:
            s.append(("t", ["Time (UTC)", "After start", "What happened", "Process", "Why it is linked", "Wireshark filter"],
                      [[ts(r["t"]), r["dt"], r["text"], pname(r.get("pid")), r["why"], (r["flt"], r["flt"], "f")]
                       for r in rows]))
        else:
            s.append(("t", ["Time (UTC)", "After start", "What happened", "Why it is linked", "Wireshark filter"],
                      [[ts(r["t"]), r["dt"], r["text"], r["why"], (r["flt"], r["flt"], "f")] for r in rows]))

    if procs:
        s = R.sec("Processes Seen in the Capture")
        s.append(("p", "This capture includes process information (recorded by Wireshark 5 on the capturing machine). "
                       "It shows which program on that machine sent or received each packet. Only the capturing "
                       "machine has this information; other hosts do not."))
        rows = []
        for pid, i in sorted(procs.items(), key=lambda z: (z[1].get("start") or 0, z[0])):
            fl0 = proc_flows.get(pid, [])
            dests = Counter(ep(f["sip"], f["sport"]) for f in fl0 if not special(f["sip"]))
            pk = sum(1 for v in fpid.values() if v == pid)
            rows.append([(str(pid), pid), i.get("name", ""), parent_txt(i), i.get("user", ""),
                         ts(i["start"]) if i.get("start") else "", i.get("path", ""), i.get("cmd", ""),
                         (f"{pk:,}", pk), ", ".join(d for d, _ in dests.most_common(3)),
                         (proc_filter(pid), proc_filter(pid), "f")])
        s.append(("t", ["PID", "Name", "Started by", "User", "Started (UTC)", "Path", "Command line", "Packets",
                        "Main destinations", "Wireshark filter"], rows))
        s.append(("p", "Process details are read directly from the capture file, so they appear here with any "
                       "tshark version. The filter column lists the process's TCP streams (or its packets) and works in "
                       "every Wireshark version. Windows sometimes attributes a few packets of a connection to the "
                       "wrong process, so treat single stray packets with care."))

    s = R.sec("14. Indicators of Compromise (IOCs)")
    s.append(("t", ["Type", "Value", "First seen (UTC)", "Seen from", "Context"],
              [[t, v, ts(i[0]), i[1], i[2]] for (t, v), i in sorted(R.iocs.items())]))

    s = R.sec("15. Limitations & Recommendations")
    s.append(("p", "Limitations: encrypted content (TLS/QUIC) is not decrypted. File extraction covers HTTP/1.x only. "
                   "Domain names are tied to each connection from its own SNI/Host or from the DNS answer that client "
                   "received before connecting. Detection uses simple rules, so results are leads to confirm."))
    s.append(("t", ["Priority", "Recommendation"], [
        ["Immediate", "Check the hosts named in the findings at endpoint level and isolate any that are confirmed."],
        ["Immediate", "Inspect extracted files in an isolated environment; never open them on a normal machine."],
        ["Short term", "Block confirmed-malicious IPs and domains at the firewall and DNS."],
        ["Short term", "Identify the service behind each unusual internal port."],
        ["Long term", "Add detection rules for the observed patterns and block cleartext HTTP downloads of programs."]]))

    # the internal ranking still picks which findings lead the summary; only the label is not shown
    lead = sorted(sorted(R.findings, key=lambda z: (SEV[z["sev"]], z["t"]))[:8], key=lambda z: z["t"])
    top = [[ts(f["t"]), f["text"], f"{f['frm']} → {f['to']}"] for f in lead]
    summ = [("p", f"Analyzed {cap.frames:,} packets over {dur:.0f} seconds across {len(ips)} internal hosts. "
                  f"{len(fl)} finding{'s' if len(fl) != 1 else ''} to review (see Suspicious Findings)."),
            ("t", ["Time (UTC)", "Main findings", "From → To"], top)]
    if cap.v6_skipped and not a.ipv6:
        summ.append(("p", f"Note: {cap.v6_skipped:,} IPv6 packets were not analyzed. Run again with --ipv6 to include them."))
    summ.append(("p", "This summary is generated from rules and must be reviewed by an analyst."))
    R.sections[sum_idx] = ("2. Executive Summary", summ)

    # raw evidence tables
    def dump(name, header, rows):
        with open(out / "raw" / name, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh); w.writerow(header); w.writerows(rows)
    dump("connections.csv", ["start_utc", "proto", "client", "client_port", "server", "server_port", "domain",
                             "domain_source", "client_to_server_bytes", "server_to_client_bytes", "packets",
                             "first_frame", "tcp_stream"],
         [[ts(f["t0"]), f["proto"], f["cip"], f["cport"], f["sip"], f["sport"], f["dom"], f["dsrc"], f["c2s"], f["s2c"],
           f["n"], f["frame"], f["stream"]] for f in flows])
    dump("http_requests.csv", ["frame", "time_utc", "client", "server", "host", "method", "uri", "answer", "user_agent"],
         [[fn, ts(r["t"]), r["src"], ep(r["dst"], r["dport"]), r["host"], r["method"], r["uri"],
           cap.http_resp.get(fn, {}).get("code", ""), r["ua"]] for fn, r in sorted(cap.http_reqs.items())])
    dump("dns_queries.csv", ["domain", "queries", "asked_by", "first_seen_utc"],
         [[d, e["n"], " ".join(e["clients"]), ts(e["t"])] for d, e in cap.dns_q.items()])
    dump("tls_hellos.csv", ["frame", "time_utc", "client", "server", "sni", "ja3"],
         [[h["frame"], ts(h["t"]), h["src"], ep(h["dst"], h["dport"]), h["sni"], h["ja3"]] for h in cap.tls])
    dump("findings.csv", ["time_utc", "what_happened", "from", "to", "wireshark_filter", "attack"],
         [[ts(f["t"]), f["text"], f["frm"], f["to"], f["flt"], f["mitre"]] for f in fl])

    print("[4/4] writing report ...")
    title = f"PCAP Analysis Report: {Path(pcap).name}"
    R.sections = [(f"{n}. " + re.sub(r"^\d+\.\s*", "", t), b) for n, (t, b) in enumerate(R.sections, 1)]
    (out / "report.html").write_text(render_html(R, title), encoding="utf-8")
    (out / "report.md").write_text(render_md(R, title), encoding="utf-8")
    print(f"Done: {out / 'report.html'}")


# ───────────────────────── export ─────────────────────────
def cell(c):
    if isinstance(c, str):
        return (c, c, "")
    return (c[0], c[1], c[2] if len(c) > 2 else "")


def html_table(hd, rows):
    h = "<table class='s'><thead><tr>" + "".join(f"<th>{esc(x)}</th>" for x in hd) + "</tr></thead><tbody>"
    wide = {"Command line", "What happened", "Why it is linked", "Main findings"}
    for r in rows:
        h += "<tr>"
        for i, c in enumerate(r):
            d, v, cls = cell(c)
            col = hd[i] if i < len(hd) else ""
            # short values keep one line and take only the room they need; long text columns get the rest
            if col == "Path":
                cls += " pth"
            elif col == "Command line":
                cls += " cmd"
            elif col not in wide and cls != "f" and len(str(d)) <= 40:
                cls += " nw"
            h += f"<td dir='ltr' class='{cls.strip()}' data-v='{esc(str(v))}'>{esc(str(d))}</td>"
        h += "</tr>"
    return h + "</tbody></table>"


CSS = """body{font-family:Segoe UI,Tahoma,sans-serif;max-width:96vw;margin:20px auto;padding:0 16px;background:#fafafa;color:#222}
h1{border-bottom:3px solid #345}h2{margin-top:36px;color:#234;border-left:5px solid #468;padding-left:10px}
.w{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:13px;background:#fff}
th,td{border:1px solid #ccc;padding:5px 8px;text-align:left;word-break:break-word}
th{background:#e8eef5;cursor:pointer;position:sticky;top:0;white-space:nowrap}
td.nw{white-space:nowrap}td.pth{min-width:180px;max-width:260px}
td.cmd{min-width:480px;font-family:Consolas,monospace;font-size:12px}
td.hi{background:#fcc;font-weight:bold}td.md{background:#fe9}td.lo{background:#dfe}
td.f{font-family:Consolas,monospace;font-size:12px;cursor:pointer;color:#145;min-width:160px;max-width:300px}
details{margin:10px 0}summary{cursor:pointer;font-weight:bold;color:#456}
#q{width:100%;padding:8px;margin:10px 0;font-size:14px}"""

JS = r"""
document.querySelectorAll('table.s th').forEach((th,i)=>th.onclick=()=>{
  const tb=th.closest('table').tBodies[0], rs=[...tb.rows], asc=th.dataset.a!=='1'; th.dataset.a=asc?'1':'0';
  rs.sort((a,b)=>{const x=a.cells[i].dataset.v,y=b.cells[i].dataset.v,nx=parseFloat(x),ny=parseFloat(y);
    const r=(!isNaN(nx)&&!isNaN(ny)&&/^[\d.]+$/.test(x)&&/^[\d.]+$/.test(y))?nx-ny:x.localeCompare(y);return asc?r:-r});
  rs.forEach(r=>tb.appendChild(r));});
document.getElementById('q').oninput=function(){const v=this.value.toLowerCase();
  document.querySelectorAll('tbody tr').forEach(r=>r.style.display=r.innerText.toLowerCase().includes(v)?'':'none');};
document.querySelectorAll('td.f').forEach(td=>{td.title='Click to copy';
  td.onclick=()=>{if(navigator.clipboard)navigator.clipboard.writeText(td.innerText);};});
"""


def render_html(R, title):
    body = f"<h1>{esc(title)}</h1><input id='q' placeholder='Search all tables (IP / domain / ...)'>"
    for t, blocks in R.sections:
        body += f"<h2>{esc(t)}</h2>"
        for b in blocks:
            if b[0] == "p":
                body += f"<p>{esc(b[1])}</p>"
            elif b[0] == "t":
                body += f"<div class='w'>{html_table(b[1], b[2])}</div>"
            elif b[0] == "d":
                body += f"<details><summary>{esc(b[1])}</summary><div class='w'>{html_table(b[2], b[3])}</div></details>"
    body += "<p style='color:#888;font-size:12px'>Generated by WireBrief</p>"
    return ("<!doctype html><html lang='en' dir='ltr'><head><meta charset='utf-8'><title>PCAP Report</title>"
            f"<style>{CSS}</style></head><body>{body}<script>{JS}</script></body></html>")


def md_cell(c):
    d, _, cls = cell(c)
    d = str(d).replace("|", "\\|")
    return f"`{d}`" if cls == "f" and d else d


def md_table(hd, rows):
    t = "| " + " | ".join(hd) + " |\n|" + "---|" * len(hd) + "\n"
    for r in rows:
        t += "| " + " | ".join(md_cell(c) for c in r) + " |\n"
    return t


def render_md(R, title):
    m = f"# {title}\n\n"
    for t, blocks in R.sections:
        m += f"## {t}\n\n"
        for b in blocks:
            if b[0] == "p":
                m += b[1] + "\n\n"
            elif b[0] == "t":
                m += md_table(b[1], b[2]) + "\n"
            elif b[0] == "d":
                m += f"<details><summary>{b[1]}</summary>\n\n{md_table(b[2], b[3])}\n</details>\n\n"
    return m + "---\n*Generated by WireBrief*\n"


if __name__ == "__main__":
    main()
