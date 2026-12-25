#!/usr/bin/env python3
"""Commands without the key, against a real server behind a P4ICS switch.

    client side -- port 1 [s1] port 2 -- attacker / peer -- port 2 [s2] port 1 -- Linux TCP server
    (unused)       decipher    cipher    (raw frames)       cipher      decipher    200.1.1.7:502

The attacker is on the untrusted link and completes a TCP connection with
the server. Then it tries to write a register: in one segment, and in every
way that keeps the command out of what a per-packet check can recognise. The
server tells whether the command was executed. It also tries to have s1, the
switch of the client side, protect the command for it. The same segments,
protected by a peer that has the key, must work.

Run via run_attacks.sh (needs NET_ADMIN, uses the loriringhio97/p4 image).
"""

import os
import random
import socket
import socketserver
import struct
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "reference"))
sys.path.insert(0, HERE)

import p4ics_ref as ref                                   # noqa: E402
from interop import EVENTS, WILDCARD, Checker, fragments, with_ip_options  # noqa: E402
from switch_harness import Port, Switch, build_switch, make_veth, sh  # noqa: E402

SYN, RST, PSH_ACK, ACK = 0x02, 0x04, 0x18, 0x10
CLIENT, SERVER = "195.11.14.5", "200.1.1.7"
PEER_SPI = 7
KEYS = ref.P4icsKeys(ref.testbed_words(256))
REGISTERS = {}


class Handler(socketserver.BaseRequestHandler):
    """Enough Modbus/TCP for function code 6 (write a register)."""

    def handle(self):
        buf = b""
        while True:
            try:
                data = self.request.recv(4096)
            except OSError:
                return
            if not data:
                return
            buf += data
            while len(buf) >= 12:
                adu, buf = buf[:12], buf[12:]
                _, _, _, _, fc, reg, value = struct.unpack("!HHHBBHH", adu)
                if fc == 6:
                    REGISTERS[reg] = value
                    self.request.sendall(adu)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def write_register(reg, value):
    return struct.pack("!HHHBBHH", 1, 0, 6, 1, 6, reg, value)


class Connection:
    """A TCP client made of raw frames on the untrusted link."""

    def __init__(self, port, sport):
        self.port, self.sport = port, sport
        self.seq, self.ack = random.randrange(1 << 31), 0
        self.port.drain()
        self.port.send(self.segment(b"", SYN))
        self.seq += 1
        reply = self.receive(lambda flags: flags & 0x12 == 0x12)
        if reply is None:
            raise RuntimeError("no SYN-ACK")
        self.ack = ref.parse(reply).seq + 1
        self.port.send(self.segment(b"", ACK))

    def segment(self, data, flags=PSH_ACK, options=b""):
        frame = bytearray(ref.build_frame(data, src=CLIENT, dst=SERVER, sport=self.sport, seq=self.seq,
                                          ack=self.ack, options=options))
        p = ref.parse(bytes(frame))
        frame[p.l4 + 13] = flags
        frame[p.l4 + 16:p.l4 + 18] = struct.pack("!H", ref.tcp_checksum(p.src, p.dst, bytes(frame[p.l4:p.end])))
        return bytes(frame)

    def receive(self, wanted, timeout=2.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            frame = self.port.recv_ics(deadline - time.time())
            if frame is None:
                return None
            p = ref.parse(frame)
            if p.dport == self.sport and wanted(frame[p.l4 + 13]):
                return frame
        return None

    def send(self, data, wrap=lambda frame: [frame], options=b""):
        """`data` as the next segment, as the frames that wrap() makes of it."""
        for frame in wrap(self.segment(data, options=options)):
            self.port.send(frame)
        self.seq += len(data)
        time.sleep(0.05)

    def close(self):
        self.port.send(self.segment(b"", RST))


class Peer:
    """The legitimate other end: has the key."""

    def __init__(self):
        self.counter = 1 << 40

    def __call__(self, frame):
        self.counter += 1
        return [ref.protect(frame, KEYS, PEER_SPI, self.counter)]


def main():
    work = build_switch(os.path.join(HERE, "..", "..", "testbed", "s1"), "/tmp/p4ics-attacks")
    make_veth("srv", "p1s")
    make_veth("wan", "p2s")
    sh("ip addr add %s/24 dev srv" % SERVER)
    sh("ip route add 195.11.14.0/24 dev srv && ip neigh add %s lladdr 00:00:00:00:00:04 dev srv" % CLIENT)
    sh("ethtool -K srv tx off >/dev/null")
    mac = open("/sys/class/net/srv/address").read().strip()
    sw = Switch(work, [(1, "p1s"), (2, "p2s")], log=os.path.join(work, "switch.log"))
    make_veth("cli", "q1s")
    make_veth("wan1", "q2s")
    s1 = Switch(work, [(1, "q1s"), (2, "q2s")], thrift_port=9091, log=os.path.join(work, "s1.log"))
    # On both, port 1 faces the hosts and port 2 the untrusted network.
    for i, (switch, near, near_mac, far) in enumerate(((s1, CLIENT, "00:00:0a:00:01:01", SERVER),
                                                       (sw, SERVER, mac, CLIENT))):
        switch.cli("table_set_default ipv4_lpm drop\n"
                   "table_add ipv4_lpm ipv4_forward %s/32 => %s 1\n"
                   "table_add ipv4_lpm ipv4_forward %s/32 => 00:00:00:00:00:05 2\n"
                   "table_add ics_sec decipher 1&&&0x1ff %s => 1000\n"
                   "table_add ics_sec cipher 2&&&0x1ff %s => 1000\n" % (near, near_mac, far, WILDCARD, WILDCARD))
        switch.set_keys(KEYS.words)
        switch.set_local(i + 1, 0, 5000 << 32)
    server = Server((SERVER, 502), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    wan, wan1, check, peer = Port("wan"), Port("wan1"), Checker(), Peer()
    sport = iter(range(41000, 42000))

    def attempt(send):
        """Run send(connection, command) and return whether the command was executed."""
        reg, value = next(sport), random.randrange(1, 65536)
        conn = Connection(wan, reg)
        send(conn, write_register(reg, value))
        time.sleep(0.3)
        conn.close()
        return REGISTERS.get(reg) == value

    def split(n, **kw):
        def send(conn, adu):
            for i in range(0, len(adu), n):
                conn.send(adu[i:i + n], **kw)
        return send

    def protected_by_s1(frame):
        """Send the frame to s1 on its untrusted port and take what comes back."""
        wan1.drain()
        wan1.send(frame)
        out = wan1.recv_ics(0.5)
        return [out] if out else [frame]

    nop = b"\x01\x01\x01\x00"
    attacks = {
        "in one segment": split(12),
        "in segments of 6 bytes": split(6),
        "in segments of 7 bytes, the MBAP header alone": split(7),
        "in segments of 1 byte": split(1),
        "with IPv4 options": split(12, wrap=lambda f: [with_ip_options(f, nop)]),
        "with 40 bytes of IPv4 options": split(12, wrap=lambda f: [with_ip_options(f, nop * 10)]),
        "in two IPv4 fragments, 4 bytes of data in the first":
            split(12, wrap=lambda f: fragments(f, 24)),
        "in two IPv4 fragments, only the TCP header in the first":
            split(12, wrap=lambda f: fragments(f, 24), options=b"\x01\x01\x01\x00"),
        "in two IPv4 fragments, the ports alone in the first":
            split(12, wrap=lambda f: fragments(f, 8)),
        "with 32 bytes of zeros where the P4ICS fields are":
            split(12, wrap=lambda f: [with_ip_options(f, bytes(32))]),
        "sent through s1, which has the key":
            split(12, wrap=protected_by_s1),
    }
    try:
        for name, send in attacks.items():
            before = sw.counter_read(EVENTS, 2)
            executed = attempt(send)
            rejected = sw.counter_read(EVENTS, 2) - before
            print("%-62s %s, %d frames rejected" % (name, "EXECUTED" if executed else "blocked", rejected))
            check("a command without the key, %s, must be rejected and counted" % name, not executed and rejected)
        for n in (12, 7, 6, 1):
            check("the same command from the peer with the key, %d bytes per segment, is executed" % n,
                  attempt(split(n, wrap=peer)))
    finally:
        s1.stop()
        sw.stop()
    print("%d/%d attack checks passed" % (check.total - check.failures, check.total))
    return 1 if check.failures else 0


if __name__ == "__main__":
    sys.exit(main())
