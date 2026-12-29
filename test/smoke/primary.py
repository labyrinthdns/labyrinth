#!/usr/bin/env python3
"""Minimal AXFR primary for the smoke test: a zone, a catalog zone
(RFC 9432) and the member zone the catalog lists. Usage: primary.py PORT"""
import socketserver
import struct
import sys

SOA, NS, A, PTR, TXT, AXFR = 6, 2, 1, 12, 16, 252


def name(n):
    return b"".join(bytes([len(p)]) + p.encode() for p in n.strip(".").split(".") if p) + b"\0"


def zone(apex, *records):
    soa = name("ns." + apex) + name("root." + apex) + struct.pack(">5I", 1, 3600, 600, 86400, 60)
    return [(apex, SOA, soa), (apex, NS, name("ns." + apex)), *records]


ZONES = {
    "sec.smoke": zone("sec.smoke", ("ns.sec.smoke", A, bytes([192, 0, 2, 1])), ("www.sec.smoke", A, bytes([192, 0, 2, 90]))),
    "cat.smoke": zone("cat.smoke", ("version.cat.smoke", TXT, b"\x012"), ("m1.zones.cat.smoke", PTR, name("member.smoke"))),
    "member.smoke": zone("member.smoke", ("www.member.smoke", A, bytes([192, 0, 2, 91]))),
}


class Primary(socketserver.StreamRequestHandler):
    def handle(self):
        while len(head := self.rfile.read(2)) == 2:
            query = self.rfile.read(struct.unpack(">H", head)[0])
            labels, i = [], 12
            while query[i]:
                labels.append(query[i + 1 : i + 1 + query[i]].decode().lower())
                i += 1 + query[i]
            qtype = struct.unpack(">H", query[i + 1 : i + 3])[0]
            records = ZONES.get(".".join(labels), [])
            answers = [*records, records[0]] if qtype == AXFR and records else records[:1]
            body = b"".join(name(o) + struct.pack(">HHIH", t, 1, 300, len(d)) + d for o, t, d in answers)
            flags = 0x8400 if records else 0x8405
            reply = query[:2] + struct.pack(">HHHHH", flags, 1, len(answers), 0, 0) + query[12 : i + 5] + body
            self.wfile.write(struct.pack(">H", len(reply)) + reply)


socketserver.ThreadingTCPServer.allow_reuse_address = True
socketserver.ThreadingTCPServer(("127.0.0.1", int(sys.argv[1])), Primary).serve_forever()
