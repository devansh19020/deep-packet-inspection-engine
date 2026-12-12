#!/usr/bin/env python3
"""Generate the synthetic PCAP captures used by the web demo.

All traffic is invented: addresses come from private and documentation
ranges (RFC 1918, RFC 5737), and payloads are written by hand. Only the
Python standard library is used, and output is deterministic.

Usage: python3 tools/generate_samples.py [output_dir]   (default: samples/)
"""

import random
import shutil
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# --------------------------------------------------------------------------
# Low-level frame building
# --------------------------------------------------------------------------

ETH_IPV4 = 0x0800
ETH_ARP = 0x0806
PROTO_TCP = 6
PROTO_UDP = 17

FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10


def ip_bytes(ip):
    return bytes(int(part) for part in ip.split("."))


def mac_bytes(mac):
    return bytes(int(part, 16) for part in mac.split(":"))


def checksum(data):
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ethernet(src_mac, dst_mac, ethertype, payload):
    return mac_bytes(dst_mac) + mac_bytes(src_mac) + struct.pack("!H", ethertype) + payload


def ipv4(src, dst, proto, payload, ident, ttl=64):
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, 20 + len(payload), ident & 0xFFFF, 0x4000,
        ttl, proto, 0, ip_bytes(src), ip_bytes(dst),
    )
    header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    return header + payload


def pseudo_header(src, dst, proto, length):
    return ip_bytes(src) + ip_bytes(dst) + struct.pack("!BBH", 0, proto, length)


def tcp(src, dst, sport, dport, seq, ack, flags, payload=b"", window=64240):
    header = struct.pack(
        "!HHIIBBHHH",
        sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF,
        5 << 4, flags, window, 0, 0,
    )
    csum = checksum(pseudo_header(src, dst, PROTO_TCP, len(header) + len(payload)) + header + payload)
    return header[:16] + struct.pack("!H", csum) + header[18:] + payload


def udp(src, dst, sport, dport, payload):
    length = 8 + len(payload)
    header = struct.pack("!HHHH", sport, dport, length, 0)
    csum = checksum(pseudo_header(src, dst, PROTO_UDP, length) + header + payload) or 0xFFFF
    return header[:6] + struct.pack("!H", csum) + payload


# --------------------------------------------------------------------------
# Capture writer
# --------------------------------------------------------------------------


class Capture:
    """Collects frames with timestamps and writes a classic little-endian PCAP."""

    def __init__(self, start=1_767_225_600.0):  # 2026-01-01T00:00:00Z
        self.clock = start
        self.frames = []
        self.ident = 1000

    def tick(self, seconds):
        self.clock += seconds

    def add(self, frame, gap=0.002):
        self.clock += gap
        self.frames.append((self.clock, frame))

    def next_ident(self):
        self.ident += 1
        return self.ident

    def write(self, path):
        with open(path, "wb") as out:
            out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
            for timestamp, frame in self.frames:
                seconds = int(timestamp)
                micros = int(round((timestamp - seconds) * 1_000_000)) % 1_000_000
                out.write(struct.pack("<IIII", seconds, micros, len(frame), len(frame)))
                out.write(frame)


class Host:
    def __init__(self, ip, mac):
        self.ip = ip
        self.mac = mac


GATEWAY_MAC = "02:00:5e:00:00:01"


def remote(ip):
    """A host beyond the gateway: frames to it carry the gateway's MAC."""
    return Host(ip, GATEWAY_MAC)


class TcpConnection:
    """Tracks sequence numbers for both sides of one TCP connection."""

    def __init__(self, cap, client, server, sport, dport, client_isn=None, server_isn=None):
        self.cap = cap
        self.client = client
        self.server = server
        self.sport = sport
        self.dport = dport
        self.cseq = client_isn if client_isn is not None else random.randrange(1 << 31)
        self.sseq = server_isn if server_isn is not None else random.randrange(1 << 31)

    def _frame(self, from_client, seq, ack, flags, payload=b""):
        src, dst = (self.client, self.server) if from_client else (self.server, self.client)
        sport, dport = (self.sport, self.dport) if from_client else (self.dport, self.sport)
        segment = tcp(src.ip, dst.ip, sport, dport, seq, ack, flags, payload)
        packet = ipv4(src.ip, dst.ip, PROTO_TCP, segment, self.cap.next_ident())
        return ethernet(src.mac, dst.mac, ETH_IPV4, packet)

    def raw(self, from_client, seq, flags, payload=b"", gap=0.002):
        """Emit a segment at an explicit sequence number (for reordering)."""
        ack = self.sseq if from_client else self.cseq
        self.cap.add(self._frame(from_client, seq, ack, flags, payload), gap)

    def handshake(self, rtt=0.02):
        self.cap.add(self._frame(True, self.cseq, 0, SYN), 0.001)
        self.cseq += 1
        self.cap.add(self._frame(False, self.sseq, self.cseq, SYN | ACK), rtt / 2)
        self.sseq += 1
        self.cap.add(self._frame(True, self.cseq, self.sseq, ACK), rtt / 2)

    def send(self, from_client, data, segment_size=1400, gap=0.002, ack_after=True):
        for start in range(0, len(data), segment_size):
            chunk = data[start:start + segment_size]
            if from_client:
                self.cap.add(self._frame(True, self.cseq, self.sseq, PSH | ACK, chunk), gap)
                self.cseq += len(chunk)
            else:
                self.cap.add(self._frame(False, self.sseq, self.cseq, PSH | ACK, chunk), gap)
                self.sseq += len(chunk)
        if ack_after:
            self.ack(not from_client)

    def ack(self, from_client, gap=0.01):
        seq, ack = (self.cseq, self.sseq) if from_client else (self.sseq, self.cseq)
        self.cap.add(self._frame(from_client, seq, ack, ACK), gap)

    def close(self):
        self.cap.add(self._frame(True, self.cseq, self.sseq, FIN | ACK), 0.01)
        self.cseq += 1
        self.cap.add(self._frame(False, self.sseq, self.cseq, FIN | ACK), 0.01)
        self.sseq += 1
        self.cap.add(self._frame(True, self.cseq, self.sseq, ACK), 0.01)

    def reset_by_server(self):
        self.cap.add(self._frame(False, 0, self.cseq, RST | ACK), 0.01)


# --------------------------------------------------------------------------
# Application payloads
# --------------------------------------------------------------------------


def http_request(method, path, host, body=b"", extra_headers=()):
    lines = [f"{method} {path} HTTP/1.1", f"Host: {host}", "User-Agent: dpi-demo/1.0", "Accept: */*"]
    lines += list(extra_headers)
    if body:
        lines.append(f"Content-Length: {len(body)}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode() + body


def http_response(status, reason, body, content_type="text/html; charset=utf-8"):
    head = (
        f"HTTP/1.1 {status} {reason}\r\n"
        f"Content-Type: {content_type}\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Server: demo-httpd\r\n\r\n"
    )
    return head.encode() + body


def html_page(title, paragraphs=40):
    text = "".join(f"<p>Paragraph {i} of a generated demo page.</p>\n" for i in range(paragraphs))
    return f"<!doctype html><html><head><title>{title}</title></head><body>\n{text}</body></html>\n".encode()


def tls_client_hello(server_name):
    name = server_name.encode()
    sni_list = struct.pack("!BH", 0, len(name)) + name
    sni_ext = struct.pack("!HHH", 0x0000, len(sni_list) + 2, len(sni_list)) + sni_list
    versions = struct.pack("!HHB", 0x002B, 5, 4) + struct.pack("!HH", 0x0304, 0x0303)
    groups = struct.pack("!HHH", 0x000A, 6, 4) + struct.pack("!HH", 0x001D, 0x0017)
    alpn_protocols = b"\x02h2\x08http/1.1"
    alpn = struct.pack("!HHH", 0x0010, len(alpn_protocols) + 2, len(alpn_protocols)) + alpn_protocols
    extensions = sni_ext + versions + groups + alpn

    ciphers = [0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030]
    body = (
        struct.pack("!H", 0x0303)
        + random.randbytes(32)
        + struct.pack("!B", 32) + random.randbytes(32)
        + struct.pack("!H", 2 * len(ciphers)) + b"".join(struct.pack("!H", c) for c in ciphers)
        + b"\x01\x00"
        + struct.pack("!H", len(extensions)) + extensions
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return struct.pack("!BHH", 0x16, 0x0303, len(handshake)) + handshake


def tls_server_hello():
    body = struct.pack("!H", 0x0303) + random.randbytes(32) + b"\x20" + random.randbytes(32) + b"\x13\x01\x00"
    body += struct.pack("!H", 6) + struct.pack("!HHH", 0x002B, 2, 0x0304)
    handshake = b"\x02" + len(body).to_bytes(3, "big") + body
    return struct.pack("!BHH", 0x16, 0x0303, len(handshake)) + handshake


def tls_application_data(length):
    return struct.pack("!BHH", 0x17, 0x0303, length) + random.randbytes(length)


def dns_name(name):
    return b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\x00"


def dns_query(txid, name, qtype=1):
    return struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + dns_name(name) + struct.pack("!HH", qtype, 1)


def dns_response(txid, name, addresses, qtype=1, rcode=0):
    flags = 0x8180 | rcode
    answers = b""
    for address in addresses:
        answers += struct.pack("!HHHIH", 0xC00C, 1, 1, 300, 4) + ip_bytes(address)
    return (
        struct.pack("!HHHHHH", txid, flags, 1, len(addresses), 0, 0)
        + dns_name(name) + struct.pack("!HH", qtype, 1) + answers
    )


def dns_lookup(cap, client, resolver, name, addresses, sport, txid, qtype=1, rcode=0):
    query = udp(client.ip, resolver.ip, sport, 53, dns_query(txid, name, qtype))
    cap.add(ethernet(client.mac, resolver.mac, ETH_IPV4, ipv4(client.ip, resolver.ip, PROTO_UDP, query, cap.next_ident())), 0.005)
    answer = udp(resolver.ip, client.ip, 53, sport, dns_response(txid, name, addresses, qtype, rcode))
    cap.add(ethernet(resolver.mac, client.mac, ETH_IPV4, ipv4(resolver.ip, client.ip, PROTO_UDP, answer, cap.next_ident())), 0.015)


def arp_request(cap, sender, target_ip):
    body = struct.pack("!HHBBH", 1, ETH_IPV4, 6, 4, 1) + mac_bytes(sender.mac) + ip_bytes(sender.ip) + b"\x00" * 6 + ip_bytes(target_ip)
    cap.add(ethernet(sender.mac, "ff:ff:ff:ff:ff:ff", ETH_ARP, body), 0.003)


def tls_session(cap, client, server, sport, server_name, app_records=3):
    conn = TcpConnection(cap, client, server, sport, 443)
    conn.handshake()
    conn.send(True, tls_client_hello(server_name))
    conn.send(False, tls_server_hello())
    for _ in range(app_records):
        conn.send(True, tls_application_data(random.randint(80, 600)))
        # One record per segment keeps every segment starting on a record boundary.
        for _ in range(random.randint(1, 3)):
            conn.send(False, tls_application_data(random.randint(400, 1300)), ack_after=False)
        conn.ack(True)
    conn.close()


# --------------------------------------------------------------------------
# Scenarios
# --------------------------------------------------------------------------

LAPTOP = Host("192.168.1.24", "02:00:00:00:00:24")
RESOLVER = Host("192.168.1.1", GATEWAY_MAC)


def web_browsing():
    cap = Capture()
    web = remote("203.0.113.10")
    code_host = remote("198.51.100.20")
    api_host = remote("198.51.100.21")

    dns_lookup(cap, LAPTOP, RESOLVER, "www.example.org", [web.ip], 53001, 0x1A01)

    conn = TcpConnection(cap, LAPTOP, web, 50412, 80)
    conn.handshake()
    conn.send(True, http_request("GET", "/index.html", "www.example.org"))
    conn.send(False, http_response(200, "OK", html_page("Example", 70)), segment_size=1400)
    conn.send(True, http_request("GET", "/style.css", "www.example.org"))
    conn.send(False, http_response(200, "OK", b"body { font-family: sans-serif; }\n" * 30, "text/css"))
    conn.send(True, http_request("GET", "/missing.png", "www.example.org"))
    conn.send(False, http_response(404, "Not Found", b"<h1>404</h1>"))
    conn.close()

    cap.tick(0.4)
    dns_lookup(cap, LAPTOP, RESOLVER, "code.example.com", [code_host.ip], 53002, 0x1A02)
    tls_session(cap, LAPTOP, code_host, 50420, "code.example.com", app_records=4)

    cap.tick(0.6)
    dns_lookup(cap, LAPTOP, RESOLVER, "api.example.com", [api_host.ip], 53003, 0x1A03)
    tls_session(cap, LAPTOP, api_host, 50421, "api.example.com", app_records=2)
    return cap


def suspicious_activity():
    cap = Capture()
    victim = Host("192.168.1.37", "02:00:00:00:00:37")
    malware_host = remote("203.0.113.66")
    blog = remote("198.51.100.80")
    c2 = remote("198.51.100.66")
    tls_host = remote("203.0.113.99")

    dns_lookup(cap, victim, RESOLVER, "malware-site.com", [malware_host.ip], 53101, 0x2B01)
    conn = TcpConnection(cap, victim, malware_host, 51001, 80)
    conn.handshake()
    conn.send(True, http_request("GET", "/payload.bin", "malware-site.com"))
    conn.send(False, http_response(200, "OK", random.randbytes(3000), "application/octet-stream"))
    conn.close()

    cap.tick(0.5)
    conn = TcpConnection(cap, victim, blog, 51002, 80)
    conn.handshake()
    conn.send(True, http_request("GET", "/wp-admin", "blog.example.net"))
    conn.send(False, http_response(302, "Found", b""))
    form = b"log=admin&pwd=hunter2&wp-submit=Log+In"
    conn.send(True, http_request("POST", "/login.php", "blog.example.net", form,
                                 ["Content-Type: application/x-www-form-urlencoded"]))
    conn.send(False, http_response(403, "Forbidden", b"<h1>Forbidden</h1>"))
    conn.close()

    cap.tick(0.5)
    dns_lookup(cap, victim, RESOLVER, "suspicious-site.com", [tls_host.ip], 53102, 0x2B02)
    tls_session(cap, victim, tls_host, 51003, "suspicious-site.com", app_records=2)

    # A reverse shell to a well-known backdoor port.
    cap.tick(1.0)
    shell = TcpConnection(cap, victim, c2, 51004, 4444)
    shell.handshake()
    for command, output in [
        (b"whoami\n", b"svc-backup\n"),
        (b"uname -a\n", b"Linux build-07 6.8.0 x86_64 GNU/Linux\n"),
        (b"cat /etc/hostname\n", b"build-07\n"),
    ]:
        shell.send(False, command)
        shell.send(True, output)
        cap.tick(0.8)
    shell.close()

    # Connection attempt to port 31337, refused by the server.
    cap.tick(0.3)
    elite = TcpConnection(cap, victim, c2, 51005, 31337)
    cap.add(elite._frame(True, elite.cseq, 0, SYN), 0.01)
    elite.cseq += 1
    elite.reset_by_server()

    # DNS lookup that fails (NXDOMAIN).
    cap.tick(0.2)
    dns_lookup(cap, victim, RESOLVER, "update.malware-site.com", [], 53103, 0x2B03, rcode=3)
    return cap


def tcp_reassembly():
    cap = Capture()
    server = remote("203.0.113.40")

    # 1. A request split into three segments that arrive out of order,
    #    with a retransmission of the first one.
    conn = TcpConnection(cap, LAPTOP, server, 52001, 80)
    conn.handshake()
    request = http_request("GET", "/reports/quarterly?year=2026&format=html", "intranet.example.com",
                           extra_headers=["Accept-Language: en-US", "Cookie: session=7f3a9c2e"])
    a, b = len(request) // 3, 2 * len(request) // 3
    base = conn.cseq
    conn.raw(True, base, PSH | ACK, request[:a])
    conn.raw(True, base + b, PSH | ACK, request[b:])          # third part arrives early
    conn.raw(True, base, PSH | ACK, request[:a])              # retransmission
    conn.raw(True, base + a, PSH | ACK, request[a:b])         # gap filled
    conn.cseq = base + len(request)
    conn.ack(False)
    conn.send(False, http_response(200, "OK", html_page("Quarterly report", 50)), segment_size=700)

    # 2. A POST whose JSON body spans several small segments.
    body = b'{"user":"analyst","query":"flows where bytes > 1000","limit":50,"pad":"' + b"x" * 900 + b'"}'
    conn.send(True, http_request("POST", "/api/search", "intranet.example.com", body,
                                 ["Content-Type: application/json"]), segment_size=400)
    conn.send(False, http_response(200, "OK", b'{"results":[]}', "application/json"))

    # 3. Two pipelined requests in one segment; the second one only shows
    #    up through stream reassembly.
    pipelined = http_request("GET", "/health", "intranet.example.com") + http_request("GET", "/admin", "intranet.example.com")
    conn.send(True, pipelined)
    conn.send(False, http_response(200, "OK", b"ok") + http_response(401, "Unauthorized", b"login required"))
    conn.close()
    return cap


def mixed_traffic():
    cap = Capture()
    clients = [Host(f"192.168.1.{n}", f"02:00:00:00:01:{n:02x}") for n in (10, 11, 12, 13, 14, 15)]
    sites = [
        ("www.example.org", "203.0.113.10"),
        ("news.example.net", "203.0.113.11"),
        ("shop.example.com", "203.0.113.12"),
        ("docs.example.org", "198.51.100.30"),
        ("cdn.example.net", "198.51.100.31"),
        ("mail.example.com", "198.51.100.32"),
        ("video.example.com", "198.51.100.33"),
    ]
    mail_server = remote("198.51.100.25")
    ssh_server = remote("203.0.113.22")
    sport = 40000
    txid = 0x3000

    for minute_slot in range(24):
        cap.tick(random.uniform(1.5, 3.5))
        client = random.choice(clients)
        name, address = random.choice(sites)
        sport += 1
        txid += 1
        dns_lookup(cap, client, RESOLVER, name, [address], 50000 + txid % 10000, txid)

        roll = random.random()
        server = remote(address)
        if roll < 0.55:
            tls_session(cap, client, server, sport, name, app_records=random.randint(1, 5))
        elif roll < 0.85:
            conn = TcpConnection(cap, client, server, sport, 80)
            conn.handshake()
            path = random.choice(["/", "/index.html", "/products", "/api/items?page=2", "/static/app.js"])
            conn.send(True, http_request("GET", path, name))
            conn.send(False, http_response(200, "OK", html_page(name, random.randint(5, 60))), segment_size=1400)
            conn.close()
        else:
            arp_request(cap, client, "192.168.1.1")

        if minute_slot == 8:
            conn = TcpConnection(cap, clients[0], ssh_server, 41022, 22)
            conn.handshake()
            conn.send(False, b"SSH-2.0-OpenSSH_9.6\r\n")
            conn.send(True, b"SSH-2.0-OpenSSH_9.6\r\n")
            for _ in range(10):
                conn.send(True, random.randbytes(random.randint(48, 160)))
                conn.send(False, random.randbytes(random.randint(48, 400)))
            conn.close()

        if minute_slot == 16:
            conn = TcpConnection(cap, clients[3], mail_server, 41025, 25)
            conn.handshake()
            for server_line, client_line in [
                (b"220 mail.example.com ESMTP\r\n", b"EHLO workstation.local\r\n"),
                (b"250 mail.example.com\r\n", b"MAIL FROM:<alerts@example.com>\r\n"),
                (b"250 OK\r\n", b"QUIT\r\n"),
            ]:
                conn.send(False, server_line)
                conn.send(True, client_line)
            conn.close()

    return cap


SAMPLES = [
    ("web-browsing.pcap", web_browsing),
    ("suspicious-activity.pcap", suspicious_activity),
    ("tcp-reassembly.pcap", tcp_reassembly),
    ("mixed-traffic.pcap", mixed_traffic),
]


def main():
    out_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "samples"
    out_dir.mkdir(parents=True, exist_ok=True)

    for file_name, build in SAMPLES:
        random.seed(file_name)
        capture = build()
        capture.write(out_dir / file_name)
        print(f"{file_name}: {len(capture.frames)} packets")

    shutil.copyfile(ROOT / "captures" / "sample.pcap", out_dir / "classic-http.pcap")
    print("classic-http.pcap: copied from captures/sample.pcap")


if __name__ == "__main__":
    main()
