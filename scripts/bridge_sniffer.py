"""Bo dem goi tren bridge lab (container python, network_mode host, CAP NET_RAW/NET_ADMIN) - CHI NGHE, khong gui.

    python bridge_sniffer.py <subnet_net_addr e.g. 10.10.0.0> <attacker_ip> <sink_ip> <out_file> [netmask]

Chay giong nhau tren Docker Desktop (host = VM) va Linux native (host = may that, --network host): AF_PACKET tren
bridge br-<id> cua mang lab, dau thoi gian kernel.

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

SO_TIMESTAMPNS = 35                                                           # = SCM_TIMESTAMPNS (x86_64/arm64)


def find_bridge(net, route_lines, prefer_mask=None):
    """Interface cua route TOI mang `net` (cot Destination cua /proc/net/route, hex little-endian). Docker Desktop
    (VM) va Linux native deu la bridge br-<id> cua mang docker. Nhieu dong khop (vd /16 va /24) -> uu tien dung mask
    `prefer_mask` (chuoi dotted) neu co, roi interface bat dau 'br-'. Khong co -> None."""
    route_hex = "".join("%02X" % b for b in reversed(socket.inet_aton(net)))
    mask_hex = "".join("%02X" % b for b in reversed(socket.inet_aton(prefer_mask))) if prefer_mask else None
    hits = []
    for ln in route_lines:
        f = ln.split()
        if len(f) > 7 and f[1] == route_hex and f[0] != "Iface":
            hits.append((f[7] != mask_hex if mask_hex else False, not f[0].startswith("br-"), f[0]))
    return sorted(hits)[0][2] if hits else None


def kernel_ts(anc):
    for lvl, typ, data in anc:
        if lvl == socket.SOL_SOCKET and typ == SO_TIMESTAMPNS and len(data) >= 16:
            sec, ns = struct.unpack("qq", data[:16])
            return sec + ns / 1e9
    return None


PACKET_STATISTICS = 6                                                          # SOL_PACKET(263) -> tpacket_stats


def kernel_drops(sock):
    """tp_drops tu lan doc truoc (kernel xoa bo dem moi lan doc). Loi -> 0."""
    try:
        return struct.unpack("II", sock.getsockopt(263, PACKET_STATISTICS, 8))[1]
    except OSError:
        return 0


CLK_EVERY = 0.1


def main(argv):
    net, att, sink, out = argv[1], argv[2], argv[3], argv[4]
    iface = find_bridge(net, open("/proc/net/route").read().splitlines(), argv[5] if len(argv) > 5 else None)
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
    s.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPNS, 1)
    CMSG = socket.CMSG_SPACE(16)
    METHODS = (b"GET ", b"POST", b"HEAD", b"PUT ", b"DELE", b"OPTI", b"PATC", b"TRAC", b"CONN", b"PROP")
    att_b, sink_b = socket.inet_aton(att), socket.inet_aton(sink)
    fh = open(out, "a", buffering=1)
    fh.write(f"# iface {iface}\n")
    fh.write("# ts kernel\n")
    warned = False
    drops = 0
    # dong ho: "# clk <wall> <mono>" moi CLK_EVERY giay (time.time(), time.monotonic() trong sniffer) -> do offset
    # wall - mono theo thoi gian (SO_TIMESTAMPNS dung dong ho THUC; buoc nhay dong ho may ao lam don dau thoi gian)
    s.settimeout(CLK_EVERY / 2)
    last_clk = -1.0
    while True:
        mono = time.monotonic()
        if mono - last_clk >= CLK_EVERY:
            fh.write(f"# clk {time.time():.6f} {mono:.6f}\n")
            last_clk = mono
        try:
            pkt, anc, _, addr = s.recvmsg(65535, CMSG)
        except socket.timeout:
            continue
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
                isn = struct.unpack(">I", l4[4:8])[0]          # ISN: phan biet phat lai voi cong nguon dung lai
                fh.write(f"S {dst} {dport} {sport} {ts:.6f} {isn}\n")
            off = (l4[12] >> 4) * 4
            if l4[off:off + 4] in METHODS:
                fh.write(f"H {dst} {dport} {ts:.6f}\n")
        elif proto == 17 and len(l4) >= 8:
            dport = struct.unpack(">H", l4[2:4])[0]
            if dst_b == sink_b and l4[8:12] == b"MARK":
                fh.write(f"M {l4[12:].decode('ascii', 'replace').strip()}\n")
                drops += kernel_drops(s)          # goi kernel rot (buffer day) cong don toi moc nay
                fh.write(f"# drops {drops}\n")
            elif dport == 53:
                fh.write(f"D {dst} {ts:.6f}\n")


if __name__ == "__main__":
    main(sys.argv)
