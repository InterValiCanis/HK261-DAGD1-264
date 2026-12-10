"""Bo dem goi tren bridge lab (container python, network_mode host, CAP NET_RAW/NET_ADMIN) - CHI NGHE, khong gui.

    python bridge_sniffer.py <subnet_net_addr e.g. 10.10.0.0> <attacker_ip> <sink_ip> <out_file>

Tim interface bridge theo /proc/net/route (nhu Zeek trong compose.py), bat promiscuous, loc BPF TRONG KERNEL chi goi
co IP nguon = attacker (khong rot goi khi burst), buffer nhan 256 MB. Moi goi TU attacker ghi 1 dong:
  S <dst> <dport> <sport>   : TCP SYN (khong ACK)  -> probe cong / mo ket noi
  H <dst> <dport>           : payload TCP bat dau bang method HTTP (request HTTP ro, khong TLS)
  D <dst>                   : UDP toi cong 53 (truy van DNS)
  M <n>                     : goi danh dau UDP toi sink (NGOAI target_cidr) -> host biet sniffer da xu ly het toi day
Cot cuoi cua S/H/D = dau thoi gian KERNEL luc nhan goi (SO_TIMESTAMPNS, epoch giay, 6 chu so thap phan), KHONG phai
luc doc: doc theo lo tu buffer khong lam don dau thoi gian. Khong co cmsg -> dung time.time() va ghi '# ts user'.
"""
import ctypes, socket, struct, sys, time

net, att, sink, out = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
route_hex = "".join("%02X" % b for b in reversed(socket.inet_aton(net)))
iface = None
for ln in open("/proc/net/route"):
    f = ln.split()
    if len(f) > 2 and f[1] == route_hex:
        iface = f[0]
        break
if not iface:
    sys.exit(f"khong tim thay bridge cho {net}")
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
s.setsockopt(socket.SOL_SOCKET, 33, 256 * 1024 * 1024)                       # SO_RCVBUFFORCE
att_k = int.from_bytes(socket.inet_aton(att), "big")
insns = [(0x28, 0, 0, 12), (0x15, 0, 3, 0x0800), (0x20, 0, 0, 26), (0x15, 0, 1, att_k), (0x06, 0, 0, 262144),
         (0x06, 0, 0, 0)]
buf = ctypes.create_string_buffer(b"".join(struct.pack("HBBI", *i) for i in insns))
s.setsockopt(socket.SOL_SOCKET, 26, struct.pack("HL", len(insns), ctypes.addressof(buf)))   # SO_ATTACH_FILTER
s.bind((iface, 0))
s.setsockopt(263, 1, struct.pack("iHH8s", socket.if_nametoindex(iface), 1, 0, b""))  # PACKET_MR_PROMISC
SO_TIMESTAMPNS = 35                                                           # = SCM_TIMESTAMPNS (x86_64/arm64)
s.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPNS, 1)
CMSG = socket.CMSG_SPACE(16)


def kernel_ts(anc):
    for lvl, typ, data in anc:
        if lvl == socket.SOL_SOCKET and typ == SO_TIMESTAMPNS and len(data) >= 16:
            sec, ns = struct.unpack("qq", data[:16])
            return sec + ns / 1e9
    return None
METHODS = (b"GET ", b"POST", b"HEAD", b"PUT ", b"DELE", b"OPTI", b"PATC", b"TRAC", b"CONN", b"PROP")
att_b, sink_b = socket.inet_aton(att), socket.inet_aton(sink)
fh = open(out, "a", buffering=1)
fh.write(f"# iface {iface}\n")
fh.write("# ts kernel\n")
warned = False
while True:
    pkt, anc, _, addr = s.recvmsg(65535, CMSG)
    ts = kernel_ts(anc)
    if ts is None:
        ts = time.time()
        if not warned:
            fh.write("# ts user\n")
            warned = True
    if addr[2] == socket.PACKET_OUTGOING:
        continue
    if len(pkt) < 34 or pkt[12:14] != b"\x08\x00":
        continue
    ip = pkt[14:]
    ihl = (ip[0] & 0xF) * 4
    if ip[12:16] != att_b:
        continue
    proto, dst_b = ip[9], ip[16:20]
    dst = socket.inet_ntoa(dst_b)
    l4 = ip[ihl:]
    if proto == 6 and len(l4) >= 20:
        sport, dport = struct.unpack(">HH", l4[:4])
        flags = l4[13]
        if flags & 0x02 and not flags & 0x10:
            fh.write(f"S {dst} {dport} {sport} {ts:.6f}\n")
        off = (l4[12] >> 4) * 4
        if l4[off:off + 4] in METHODS:
            fh.write(f"H {dst} {dport} {ts:.6f}\n")
    elif proto == 17 and len(l4) >= 8:
        dport = struct.unpack(">H", l4[2:4])[0]
        if dst_b == sink_b and l4[8:12] == b"MARK":
            fh.write(f"M {l4[12:].decode('ascii', 'replace').strip()}\n")
        elif dport == 53:
            fh.write(f"D {dst} {ts:.6f}\n")
