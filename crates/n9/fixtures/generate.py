"""Independent synthetic IPv4/UDP and G-PDU wire fixtures, Python standard library."""
import struct
from ipaddress import IPv4Address
from pathlib import Path

def ipv4(src, dst, data):
    payload = struct.pack("!HHHH", 1234, 4321, 8 + len(data), 0) + data
    base = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, 0x4000, 64, 17, 0,
                       IPv4Address(src).packed, IPv4Address(dst).packed)
    s = sum(struct.unpack("!10H", base))
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return base[:10] + struct.pack("!H", (~s) & 0xffff) + base[12:] + payload

def gtpu(teid, direction, qfi, inner):
    # TS 29.281 G-PDU, E flag, no S/PN; 38.415 minimal UL or DL PSC.
    optional = bytes([0, 0, 0, 0x85, 1, direction, qfi, 0])
    return struct.pack("!BBHI", 0x34, 0xff, len(optional) + len(inner), teid) + optional + inner
here=Path(__file__).parent
for name, src,dst,teid,direction,data in [
    ("uplink","10.45.0.2","192.0.2.5",0x01020304,0x10,b"N9-UL"),
    ("downlink","192.0.2.5","10.45.0.2",0x10203040,0,b"N9-DL"),
]:
    inner=ipv4(src,dst,data)
    for suffix, content in [("inner",inner),("gtpu",gtpu(teid,direction,9,inner))]:
        (here/f"{name}-{suffix}.hex").write_text(content.hex()+"\n")
