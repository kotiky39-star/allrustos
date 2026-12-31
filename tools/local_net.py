"""Локальная сеть главной фазы смоук-теста вместо QEMU user-mode (slirp).

Зачем не slirp: шаги nslookup/netdemo раньше ходили во внешний DNS через
slirp (10.0.2.3) и зависели от сети хоста, а в окружениях, где UDP-сокетам
хоста запрещён sendto, slirp вообще не может доставить датаграмму гостя
локальному ответчику. Здесь гость подключён через `-netdev dgram` на
unix-сокете (если AF_UNIX SOCK_DGRAM запрещён окружением — fallback:
UDP loopback 127.0.0.1, а если окружение запрещает ещё и inet sendto
(QEMU dgram inet шлёт именно sendto на неподключённом сокете) — TCP
stream `-netdev socket,connect=` с 4-байтным префиксом длины кадра;
кадры Ethernet те же; принудительно QAH_LOCAL_NET_TRANSPORT=udp|tcp|unix):
кадры целиком приходят в процесс, и он честно
играет роль сети 10.0.2.0/24 — DHCP-сервер, шлюз (ARP/ICMP), IPv6-шлюз
(NDP/ICMPv6) и DNS-сервер 10.0.2.100. Значения аренды те же, что у slirp
(10.0.2.15/24, gw 10.0.2.2, dns 10.0.2.3), запросы гостя валидируются;
невалидный DNS-запрос ответа не получает. Фазы tcp и virtio-net по-прежнему
работают на slirp (hostfwd и virtio-net им нужны именно от QEMU).

DNS A-адрес — из TEST-NET-3 (RFC 5737, документационный диапазон): он не
может прийти из настоящего DNS, поэтому шаг проверяет точный адрес.

Строка 14 реестра 15.5: первый DHCP REQUEST получает NAK (гость обязан
начать выбор заново), аренда короткая (16 с, T1 8 с — продление видно в
главной фазе), в опции 6 два DNS-сервера: 10.0.2.3 молчит, 10.0.2.100
отвечает (резервный путь гостя), первый запрос example.net теряется
(повтор гостя), example.com имеет и AAAA (2001:db8::123, документационный
диапазон RFC 3849). Плюс TCP-пир 10.0.2.100:8080: MSS 512, window scale,
SACK; первый сегмент гостя теряется, ответ гостю идёт с перестановкой
сегментов, FIN пира ретранслируется для проверки TIME_WAIT гостя.

Строка 15 реестра 15.5: живой RA/DHCPv6. На Router Solicitation гостя
шлюз fec0::2 отвечает unicast Router Advertisement (M-флаг, автономный
префикс fec0::/64, valid 3600 с): гость обязан собрать SLAAC-адрес
EUI-64 и по M-флагу запустить DHCPv6; сервер IA_NA выдаёт fec0::99
(Solicit->Advertise, Request с предложенным адресом -> Reply). DAD-пробы
гостя (NS с src ::) записываются в статистику, конфликта нет — молчим.
Сразу после DHCPv6 Reply шлётся повторный периодический RA (unsolicited,
ff02::1, тот же префикс и M-флаг): гость обязан сохранить адрес DHCPv6
fec0::99, а не откатиться на SLAAC — DHCPv6 после Reply терминален и
сам свой адрес не вернёт.
"""
import os
import socket
import tempfile
import threading

GUEST_IP = bytes([10, 0, 2, 15])
GATEWAY_IP = bytes([10, 0, 2, 2])
DHCP_DNS_IP = bytes([10, 0, 2, 3])
NETMASK = bytes([255, 255, 255, 0])
GATEWAY_MAC = bytes([0x52, 0x55, 0x0A, 0x00, 0x02, 0x02])
DNS_IP = bytes([10, 0, 2, 100])
DNS_MAC = bytes([0x52, 0x55, 0x0A, 0x00, 0x02, 0x64])
DNS_PORT = 53
GATEWAY_IP6 = bytes.fromhex("fec00000000000000000000000000002")
# Строка 15: префикс SLAAC и адрес DHCPv6 IA_NA (та же сеть fec0::/64,
# что статический адрес и шлюз гостя; значения — как в хост-тесте abi).
SLAAC_PREFIX6 = bytes.fromhex("fec00000000000000000000000000000")
DHCP6_ADDR = bytes.fromhex("fec00000000000000000000000000099")
ALL_ROUTERS6 = bytes.fromhex("ff020000000000000000000000000002")
ALL_SERVERS6 = bytes.fromhex("ff020000000000000000000100000002")
ALL_NODES6 = bytes.fromhex("ff020000000000000000000000000001")

LOCAL_DNS_ANSWER = bytes([192, 0, 2, 123])
LOCAL_DNS_QUESTION = b"\x07example\x03com\x00\x00\x01\x00\x01"  # example.com A IN
# ID запросов: kernel dns.rs (nslookup) и userland netdemo.
LOCAL_DNS_QUERY_IDS = (0x434F, 0x1234)
# Вопрос -> (тип, rdata, допустимые ID): A/AAAA example.com и A example.net
# (последний — проверка резервного сервера и повтора: первый запрос к нему
# LocalNet теряет).
LOCAL_DNS_QUESTIONS = {
    LOCAL_DNS_QUESTION: (1, LOCAL_DNS_ANSWER, LOCAL_DNS_QUERY_IDS),
    b"\x07example\x03com\x00\x00\x1c\x00\x01": (
        28, bytes.fromhex("20010db8000000000000000000000123"), (0x434F,)),
    b"\x07example\x03net\x00\x00\x01\x00\x01": (
        1, bytes([192, 0, 2, 124]), (0x434F,)),
}
TCP_PORT = 8080
TCP_PEER_MSS = 512
TCP_PEER_WSCALE = 1
TCP_PEER_WINDOW = 2048  # поле окна; эффективное — << TCP_PEER_WSCALE
TCP_RX_TOTAL = 8192   # сколько байт паттерна ждём от гостя
TCP_TX_TOTAL = 4096   # сколько байт паттерна шлём гостю с перестановкой

ETH_IPV4 = 0x0800
ETH_ARP = 0x0806
ETH_IPV6 = 0x86DD
BROADCAST_MAC = b"\xff" * 6


def checksum(data):
    """Контрольная сумма Интернета (RFC 1071)."""
    if len(data) % 2:
        data += b"\x00"
    total = sum(int.from_bytes(data[i:i + 2], "big")
                for i in range(0, len(data), 2))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def local_dns_response(query):
    """Настоящий DNS-ответ на валидный запрос из LOCAL_DNS_QUESTIONS, иначе None.

    Запрос проверяется целиком: известный для вопроса ID, флаги RD без QR,
    QDCOUNT=1, остальные счётчики нулевые, вопрос — ровно один из известных
    без хвоста.
    """
    if len(query) < 12:
        return None
    query_id, flags, qd, an, ns, ar = (
        int.from_bytes(query[i:i + 2], "big") for i in range(0, 12, 2))
    if flags != 0x0100 or (qd, an, ns, ar) != (1, 0, 0, 0):
        return None
    question = query[12:]
    entry = LOCAL_DNS_QUESTIONS.get(question)
    if entry is None:
        return None
    rtype, rdata, query_ids = entry
    if query_id not in query_ids:
        return None
    header = b"".join(
        value.to_bytes(2, "big")
        for value in (query_id, 0x8180, 1, 1, 0, 0)  # QR+RD+RA, RCODE=0
    )
    answer = (
        b"\xc0\x0c"  # compression pointer на имя вопроса
        + rtype.to_bytes(2, "big")
        + (1).to_bytes(2, "big")  # CLASS IN
        + (60).to_bytes(4, "big")  # TTL
        + len(rdata).to_bytes(2, "big")
        + rdata
    )
    return header + question + answer


def _frame(dst_mac, src_mac, ethertype, payload):
    frame = dst_mac + src_mac + ethertype.to_bytes(2, "big") + payload
    return frame.ljust(60, b"\x00")  # минимальный размер кадра Ethernet


def _ipv4(src, dst, proto, payload):
    header = bytearray(20)
    header[0] = 0x45
    header[2:4] = (20 + len(payload)).to_bytes(2, "big")
    header[8] = 64  # TTL
    header[9] = proto
    header[12:16] = src
    header[16:20] = dst
    header[10:12] = checksum(bytes(header)).to_bytes(2, "big")
    return bytes(header) + payload


def _udp(src_ip, dst_ip, src_port, dst_port, data):
    segment = bytearray(8 + len(data))
    segment[0:2] = src_port.to_bytes(2, "big")
    segment[2:4] = dst_port.to_bytes(2, "big")
    segment[4:6] = len(segment).to_bytes(2, "big")
    segment[8:] = data
    pseudo = src_ip + dst_ip + bytes([0, 17]) + len(segment).to_bytes(2, "big")
    segment[6:8] = (checksum(pseudo + bytes(segment)) or 0xFFFF).to_bytes(2, "big")
    return bytes(segment)


def _ipv6(src, dst, next_header, payload):
    header = bytearray(40)
    header[0] = 0x60
    header[4:6] = len(payload).to_bytes(2, "big")
    header[6] = next_header
    header[7] = 255  # hop limit (NDP требует 255)
    header[8:24] = src
    header[24:40] = dst
    return bytes(header) + payload


def _icmp6(src, dst, msg):
    pseudo = src + dst + len(msg).to_bytes(4, "big") + bytes([0, 0, 0, 58])
    msg = bytearray(msg)
    msg[2:4] = b"\x00\x00"
    msg[2:4] = checksum(pseudo + bytes(msg)).to_bytes(2, "big")
    return bytes(msg)


def _udp6(src, dst, src_port, dst_port, data):
    segment = bytearray(8 + len(data))
    segment[0:2] = src_port.to_bytes(2, "big")
    segment[2:4] = dst_port.to_bytes(2, "big")
    segment[4:6] = len(segment).to_bytes(2, "big")
    segment[8:] = data
    pseudo = src + dst + len(segment).to_bytes(4, "big") + bytes([0, 0, 0, 17])
    segment[6:8] = (checksum(pseudo + bytes(segment)) or 0xFFFF).to_bytes(2, "big")
    return bytes(segment)


class LocalNet:
    """Сеть 10.0.2.0/24 на кадрах Ethernet: DHCP, ARP, ICMP, NDP, DNS.

    `handle_frame` — чистая логика (хост-тесты гоняют её без QEMU);
    `start`/`stop` — поток на unix dgram-сокете для `-netdev dgram`.
    """

    def __init__(self):
        self.seen_ids = []  # ID валидных DNS-запросов гостя
        self.errors = []  # невалидные DNS-запросы (шаги смоука их проверяют)
        self._sock = None
        self._thread = None
        self._stop = threading.Event()
        self.qemu_path = None
        self.responder_path = None
        self.transport = None  # "unix" | "udp" | "tcp" после start()
        self.qemu_addr = None       # ("127.0.0.1", port) для udp
        self.responder_addr = None
        self._workdir = None
        self._listener = None
        self._conn = None
        self._dhcp_nak_sent = False  # первый REQUEST получает NAK (строка 14)
        self._dns_dropped = False    # первый запрос example.net теряется
        self.tcp = {}                # состояние/статистика TCP-пира :8080
        # Строка 15: счётчики живого RA/DHCPv6 и цели DAD-проб гостя.
        self.ipv6 = {"rs": 0, "ra": 0, "ra_repeat": 0, "solicit": 0,
                     "request": 0, "request_addr_ok": False, "dad": []}

    # -- логика кадров ----------------------------------------------------

    def handle_frame(self, frame):
        """Ответные кадры на один кадр гостя (обычно 0 или 1)."""
        if len(frame) < 14:
            return []
        dst_mac, src_mac = frame[0:6], frame[6:12]
        ethertype = int.from_bytes(frame[12:14], "big")
        payload = frame[14:]
        if ethertype == ETH_ARP:
            reply = self._arp(src_mac, payload)
        elif ethertype == ETH_IPV4:
            reply = self._ipv4_frame(src_mac, payload)
        elif ethertype == ETH_IPV6:
            reply = self._ipv6_frame(src_mac, payload)
        else:
            reply = None
        if isinstance(reply, list):
            return reply
        return [reply] if reply else []

    def _arp(self, src_mac, payload):
        if len(payload) < 28:
            return None
        htype, ptype = (int.from_bytes(payload[i:i + 2], "big") for i in (0, 2))
        oper = int.from_bytes(payload[6:8], "big")
        if (htype, ptype, payload[4], payload[5], oper) != (1, ETH_IPV4, 6, 4, 1):
            return None
        sha, spa, tpa = payload[8:14], payload[14:18], payload[24:28]
        if sha != src_mac:
            return None
        mac = {GATEWAY_IP: GATEWAY_MAC, DHCP_DNS_IP: GATEWAY_MAC,
               DNS_IP: DNS_MAC}.get(tpa)
        if mac is None:
            return None
        reply = (
            (1).to_bytes(2, "big") + ETH_IPV4.to_bytes(2, "big")
            + bytes([6, 4]) + (2).to_bytes(2, "big")  # oper = reply
            + mac + tpa + sha + spa
        )
        return _frame(sha, mac, ETH_ARP, reply)

    def _ipv4_frame(self, src_mac, packet):
        if len(packet) < 20 or packet[0] >> 4 != 4:
            return None
        ihl = (packet[0] & 0x0F) * 4
        total = int.from_bytes(packet[2:4], "big")
        if ihl < 20 or total < ihl or total > len(packet):
            return None
        if checksum(packet[:ihl]) != 0:
            return None
        if int.from_bytes(packet[6:8], "big") & 0x3FFF:
            return None  # фрагменты не поддерживаем, как и ядро гостя
        proto, src, dst = packet[9], packet[12:16], packet[16:20]
        payload = packet[ihl:total]
        if proto == 1:  # ICMP echo до шлюза
            return self._icmp(src_mac, src, dst, payload)
        if proto == 17:  # UDP: DHCP и DNS
            return self._udp_frame(src_mac, src, dst, payload)
        if proto == 6 and dst == DNS_IP:  # TCP-пир строки 14
            return self._tcp_frame(src_mac, src, payload)
        return None

    def _icmp(self, src_mac, src, dst, payload):
        if dst != GATEWAY_IP or len(payload) < 8 or payload[0] != 8:
            return None
        if checksum(payload) != 0:
            return None
        reply = bytearray(payload)
        reply[0] = 0  # echo reply; id/seq/данные — как в запросе
        reply[2:4] = b"\x00\x00"
        reply[2:4] = checksum(bytes(reply)).to_bytes(2, "big")
        return _frame(src_mac, GATEWAY_MAC, ETH_IPV4,
                      _ipv4(GATEWAY_IP, src, 1, bytes(reply)))

    def _udp_frame(self, src_mac, src, dst, payload):
        if len(payload) < 8:
            return None
        src_port, dst_port, length = (
            int.from_bytes(payload[i:i + 2], "big") for i in (0, 2, 4))
        if length < 8 or length > len(payload):
            return None
        data = payload[8:length]
        if dst_port == 67:
            return self._dhcp(src_mac, data)
        if dst == DNS_IP and dst_port == DNS_PORT:
            if (not self._dns_dropped
                    and data[12:] == b"\x07example\x03net\x00\x00\x01\x00\x01"):
                # Потеря первого запроса: гость обязан повторить (строка 14).
                self._dns_dropped = True
                return None
            response = local_dns_response(data)
            if response is None:
                self.errors.append(f"invalid DNS query: {data.hex()}")
                return None
            self.seen_ids.append(int.from_bytes(data[0:2], "big"))
            return _frame(src_mac, DNS_MAC, ETH_IPV4,
                          _ipv4(DNS_IP, src, 17,
                                _udp(DNS_IP, src, DNS_PORT, src_port, response)))
        return None

    def _dhcp(self, src_mac, data):
        # BOOTP: 236 байт заголовка + magic cookie + опции.
        if len(data) < 240 or data[0] != 1 or data[1] != 1 or data[2] != 6:
            return None
        if data[236:240] != bytes.fromhex("63825363"):
            return None
        if data[28:34] != src_mac:  # chaddr обязан совпасть с кадром
            return None
        options = {}
        i = 240
        while i < len(data):
            code = data[i]
            i += 1
            if code == 255:
                break
            if code == 0:
                continue
            if i >= len(data):
                return None
            length = data[i]
            i += 1
            if i + length > len(data):
                return None
            options[code] = data[i:i + length]
            i += length
        msg_type = options.get(53, b"\x00")[0]
        if msg_type == 1:  # DISCOVER -> OFFER
            reply_type = 2
        elif msg_type == 3:  # REQUEST -> ACK, если просят нашу аренду
            if options.get(50, GUEST_IP) != GUEST_IP:
                return None
            if options.get(54, GATEWAY_IP) != GATEWAY_IP:
                return None
            if 50 in options and not self._dhcp_nak_sent:
                # Первый REQUEST (выбор адреса) — отказ: гость обязан
                # начать заново, а не зависнуть (строка 14). Продление
                # (ciaddr, без опции 50) NAK не получает.
                self._dhcp_nak_sent = True
                reply_type = 6  # DHCPNAK
            else:
                reply_type = 5
        else:
            return None
        reply = bytearray(240)
        reply[0] = 2  # BOOTREPLY
        reply[1] = 1
        reply[2] = 6
        reply[4:8] = data[4:8]  # xid
        reply[10:12] = data[10:12]  # flags (broadcast)
        reply[16:20] = GUEST_IP if reply_type != 6 else bytes(4)  # yiaddr
        reply[20:24] = GATEWAY_IP  # siaddr
        reply[28:34] = src_mac  # chaddr
        reply[236:240] = bytes.fromhex("63825363")
        for code, value in (
            (53, bytes([reply_type])),
            (54, GATEWAY_IP),
            (51, (16).to_bytes(4, "big")),  # короткая аренда (строка 14)
            (58, (8).to_bytes(4, "big")),  # T1: продление видно в фазе
            (59, (14).to_bytes(4, "big")),  # T2
            (1, NETMASK),
            (3, GATEWAY_IP),
            # Основной DNS молчит, резервный отвечает (строка 14).
            (6, DHCP_DNS_IP + DNS_IP),
        ):
            reply += bytes([code, len(value)]) + value
        reply += b"\xff"
        return _frame(src_mac, GATEWAY_MAC, ETH_IPV4,
                      _ipv4(GATEWAY_IP, b"\xff" * 4, 17,
                            _udp(GATEWAY_IP, b"\xff" * 4, 67, 68, bytes(reply))))

    # -- TCP-пир 10.0.2.100:8080 (строка 14) ------------------------------
    # Честный собеседник гостя, а не эхо: согласует MSS 512 / window scale /
    # SACK, теряет первый сегмент данных гостя (гость обязан доставить его
    # fast retransmit по dupACK+SACK или по RTO), сверяет паттерн 8192 байт,
    # отвечает 4096 байтами с перестановкой сегментов (гость обязан собрать
    # их буфером переупорядочивания и подтвердить SACK-ом), затем FIN и его
    # ретрансмиссия (гость в TIME_WAIT обязан подтвердить ещё раз).
    # Статистика — self.tcp, смоук проверяет её целиком.

    def _tcp_seg(self, st, seq, ack, flags, options=b"", data=b""):
        opt = options.ljust((len(options) + 3) // 4 * 4, b"\x01")
        seg = bytearray(20 + len(opt) + len(data))
        seg[0:2] = TCP_PORT.to_bytes(2, "big")
        seg[2:4] = st["guest_port"].to_bytes(2, "big")
        seg[4:8] = (seq & 0xFFFFFFFF).to_bytes(4, "big")
        seg[8:12] = (ack & 0xFFFFFFFF).to_bytes(4, "big")
        seg[12] = ((20 + len(opt)) // 4) << 4
        seg[13] = flags
        seg[14:16] = TCP_PEER_WINDOW.to_bytes(2, "big")
        seg[20:20 + len(opt)] = opt
        seg[20 + len(opt):] = data
        pseudo = (DNS_IP + st["guest_ip"] + bytes([0, 6])
                  + len(seg).to_bytes(2, "big"))
        seg[16:18] = checksum(pseudo + bytes(seg)).to_bytes(2, "big")
        return _frame(st["guest_mac"], DNS_MAC, ETH_IPV4,
                      _ipv4(DNS_IP, st["guest_ip"], 6, bytes(seg)))

    def _tcp_ack(self, st):
        """Кумулятивный ACK + SACK-блоки по буферу вне порядка."""
        options = b""
        if st["buffered"]:
            blocks = []
            for seq in sorted(st["buffered"]):
                end = seq + len(st["buffered"][seq])
                if blocks and seq <= blocks[-1][1]:
                    blocks[-1][1] = max(blocks[-1][1], end)
                else:
                    blocks.append([seq, end])
            body = b"".join(a.to_bytes(4, "big") + b.to_bytes(4, "big")
                            for a, b in blocks[:3])
            options = bytes([5, 2 + len(body)]) + body
        ack = st["rcv_nxt"] + (1 if st["fin_acked"] else 0)
        return self._tcp_seg(st, st["snd_nxt"], ack, 0x10, options)

    def _tcp_frame(self, src_mac, src, payload):
        if len(payload) < 20:
            return []
        src_port, dst_port = (int.from_bytes(payload[i:i + 2], "big")
                              for i in (0, 2))
        if dst_port != TCP_PORT:
            return []
        seq = int.from_bytes(payload[4:8], "big")
        ack = int.from_bytes(payload[8:12], "big")
        off = (payload[12] >> 4) * 4
        if off < 20 or off > len(payload):
            return []
        pseudo = src + DNS_IP + bytes([0, 6]) + len(payload).to_bytes(2, "big")
        if checksum(pseudo + payload) != 0:
            self.errors.append("tcp: bad checksum from guest")
            return []
        flags = payload[13]
        data = payload[off:]
        opts = {}
        i = 20
        while i < off:
            kind = payload[i]
            if kind == 0:
                break
            if kind == 1:
                i += 1
                continue
            if i + 1 >= off:
                break
            length = payload[i + 1]
            if length < 2 or i + length > off:
                break
            opts[kind] = payload[i + 2:i + length]
            i += length

        if flags & 0x02 and not flags & 0x10:  # SYN: новое соединение
            st = self.tcp = {
                "guest_mac": src_mac, "guest_ip": src,
                "guest_port": src_port, "isn": 0x70000000,
                "rcv_nxt": seq + 1, "snd_nxt": 0x70000001,
                "buffered": {}, "received": bytearray(),
                "guest_mss": int.from_bytes(opts.get(2, b"\x00\x00"), "big"),
                "guest_wscale": opts.get(3, b"\xff")[0],
                "guest_sack_perm": 4 in opts,
                "max_seg": 0, "dropped_seq": None, "retransmit_seen": False,
                "sack_from_guest": False, "pattern_ok": False,
                "response_sent": False, "fin_seq": None, "fin_acked": False,
                "peer_fin_seq": None, "fin_ack_count": 0,
                "timewait_reack": False,
            }
            options = (bytes([2, 4]) + TCP_PEER_MSS.to_bytes(2, "big")
                       + bytes([4, 2, 3, 3, TCP_PEER_WSCALE, 1]))
            return [self._tcp_seg(st, st["isn"], st["rcv_nxt"], 0x12, options)]

        st = self.tcp
        if not st or src_port != st["guest_port"] or src != st["guest_ip"]:
            return []
        if 5 in opts:  # SACK-блоки гостя по нашему переставленному ответу
            st["sack_from_guest"] = True
        replies = []

        if data:
            st["max_seg"] = max(st["max_seg"], len(data))
            if st["dropped_seq"] is None and seq == st["rcv_nxt"]:
                # Первый сегмент данных теряем молча: ни ACK, ни буфера.
                st["dropped_seq"] = seq
                return []
            if seq == st["dropped_seq"]:
                st["retransmit_seen"] = True
            # Собираем поток: в порядке — в received, будущие — в буфер.
            end = seq + len(data)
            if end > st["rcv_nxt"]:
                if seq < st["rcv_nxt"]:
                    data = data[st["rcv_nxt"] - seq:]
                    seq = st["rcv_nxt"]
                if seq == st["rcv_nxt"]:
                    st["received"] += data
                    st["rcv_nxt"] += len(data)
                    while st["rcv_nxt"] in st["buffered"]:
                        chunk = st["buffered"].pop(st["rcv_nxt"])
                        st["received"] += chunk
                        st["rcv_nxt"] += len(chunk)
                else:
                    st["buffered"].setdefault(seq, data)
            replies.append(self._tcp_ack(st))
            if (len(st["received"]) >= TCP_RX_TOTAL
                    and not st["response_sent"]):
                st["pattern_ok"] = all(
                    b == (i * 7 + 3) & 0xFF
                    for i, b in enumerate(st["received"][:TCP_RX_TOTAL]))
                if not st["pattern_ok"]:
                    self.errors.append("tcp: guest pattern mismatch")
                st["response_sent"] = True
                pattern = bytes((i * 13 + 5) & 0xFF
                                for i in range(TCP_TX_TOTAL))
                # Перестановка: сегменты 2,3,4 раньше 1, дальше по порядку.
                order = [1, 2, 3, 0, 4, 5, 6, 7]
                for idx in order:
                    chunk = pattern[idx * 512:(idx + 1) * 512]
                    replies.append(self._tcp_seg(
                        st, st["snd_nxt"] + idx * 512, st["rcv_nxt"],
                        0x18, b"", chunk))
                st["snd_nxt"] += TCP_TX_TOTAL

        if flags & 0x01:  # FIN гостя
            fin_seq = seq + len(data)
            if fin_seq == st["rcv_nxt"] and not st["fin_acked"]:
                st["fin_seq"] = fin_seq
                st["fin_acked"] = True
                replies.append(self._tcp_ack(st))
                if st["peer_fin_seq"] is None:
                    st["peer_fin_seq"] = st["snd_nxt"]
                    replies.append(self._tcp_seg(
                        st, st["peer_fin_seq"], st["rcv_nxt"] + 1, 0x11))
                    st["snd_nxt"] += 1
            elif st["fin_acked"]:
                replies.append(self._tcp_ack(st))

        if (flags & 0x10 and st["peer_fin_seq"] is not None
                and ack == st["peer_fin_seq"] + 1):
            st["fin_ack_count"] += 1
            if st["fin_ack_count"] == 1:
                # Ретрансмиссия нашего FIN: гость в TIME_WAIT обязан
                # подтвердить её ещё раз, а не молчать/не слать RST.
                replies.append(self._tcp_seg(
                    st, st["peer_fin_seq"], st["rcv_nxt"] + 1, 0x11))
            elif st["fin_ack_count"] >= 2:
                st["timewait_reack"] = True
        return replies


    def _ipv6_frame(self, src_mac, packet):
        if len(packet) < 40 or packet[0] >> 4 != 6 or packet[6] not in (17, 58):
            return None
        length = int.from_bytes(packet[4:6], "big")
        if 40 + length > len(packet):
            return None
        src, dst, msg = packet[8:24], packet[24:40], packet[40:40 + length]
        if packet[6] == 17:  # UDP: DHCPv6-клиент гостя (строка 15)
            return self._dhcp6(src_mac, src, dst, msg)
        if len(msg) < 4:
            return None
        pseudo = src + dst + len(msg).to_bytes(4, "big") + bytes([0, 0, 0, 58])
        if checksum(pseudo + msg) != 0:
            return None
        if msg[0] == 135 and len(msg) >= 24:
            if msg[8:24] == GATEWAY_IP6:
                # Neighbor Solicitation -> Advertisement шлюза fec0::2.
                na = bytearray(32)
                na[0] = 136
                na[4] = 0x60  # Solicited + Override
                na[8:24] = GATEWAY_IP6
                na[24] = 2  # Target Link-Layer Address
                na[25] = 1
                na[26:32] = GATEWAY_MAC
                return _frame(src_mac, GATEWAY_MAC, ETH_IPV6,
                              _ipv6(GATEWAY_IP6, src, 58,
                                    _icmp6(GATEWAY_IP6, src, bytes(na))))
            if src == bytes(16):
                # DAD-проба гостя (строка 15): конфликта нет, молчим,
                # но цель записываем — смоук проверяет обе пробы.
                self.ipv6["dad"].append(msg[8:24])
            return None
        if msg[0] == 133:  # Router Solicitation -> RA (строка 15)
            return self._router_advert(src_mac, src, dst, msg)
        if msg[0] == 128 and dst == GATEWAY_IP6 and len(msg) >= 8:
            reply = bytearray(msg)
            reply[0] = 129  # echo reply; id/seq/данные — как в запросе
            return _frame(src_mac, GATEWAY_MAC, ETH_IPV6,
                          _ipv6(GATEWAY_IP6, src, 58,
                                _icmp6(GATEWAY_IP6, src, bytes(reply))))
        return None

    def _router_advert(self, src_mac, src, dst, msg):
        """RA на валидный RS: M-флаг + автономный префикс fec0::/64.

        RS валидируется целиком: ff02::2, link-local источник, code 0,
        опция Source Link-Layer Address совпадает с MAC кадра. Ответ —
        unicast на link-local гостя (RFC 4861 допускает ответ на RS).
        """
        if dst != ALL_ROUTERS6 or len(msg) < 16 or msg[1] != 0:
            return None
        if src[0] != 0xFE or src[1] & 0xC0 != 0x80:
            return None  # источник RS обязан быть link-local
        if msg[8] != 1 or msg[9] != 1 or msg[10:16] != src_mac:
            return None  # SLLA обязана совпасть с кадром
        self.ipv6["rs"] += 1
        return self._ra_frame(src_mac, src)

    def _ra_frame(self, dst_mac, dst_ip6):
        """Кадр RA шлюза: M-флаг + автономный fec0::/64 (valid 3600).

        Один и тот же RA отвечает на RS (unicast на link-local гостя) и
        уходит периодическим unsolicited на ff02::1 после DHCPv6 Reply.
        """
        ra = bytearray(16)
        ra[0] = 134
        ra[4] = 64     # Cur Hop Limit
        ra[5] = 0x80   # M=1: адреса выдаёт DHCPv6 (O=0)
        ra[6:8] = (1800).to_bytes(2, "big")  # Router Lifetime
        # Source Link-Layer Address шлюза.
        ra += bytes([1, 1]) + GATEWAY_MAC
        # Prefix Information: fec0::/64, L+A, valid 3600, preferred 1800.
        prefix = bytearray(32)
        prefix[0] = 3
        prefix[1] = 4
        prefix[2] = 64
        prefix[3] = 0xC0  # on-link + autonomous (SLAAC)
        prefix[4:8] = (3600).to_bytes(4, "big")
        prefix[8:12] = (1800).to_bytes(4, "big")
        prefix[16:32] = SLAAC_PREFIX6
        ra += prefix
        self.ipv6["ra"] += 1
        return _frame(dst_mac, GATEWAY_MAC, ETH_IPV6,
                      _ipv6(GATEWAY_IP6, dst_ip6, 58,
                            _icmp6(GATEWAY_IP6, dst_ip6, bytes(ra))))

    @staticmethod
    def _dhcp6_options(data):
        """Опции DHCPv6 TLV -> {code: body}; None при битой длине."""
        options = {}
        off = 0
        while off + 4 <= len(data):
            code = int.from_bytes(data[off:off + 2], "big")
            length = int.from_bytes(data[off + 2:off + 4], "big")
            if off + 4 + length > len(data):
                return None
            options.setdefault(code, data[off + 4:off + 4 + length])
            off += 4 + length
        return options if off == len(data) else None

    def _dhcp6(self, src_mac, src, dst, segment):
        """DHCPv6 IA_NA сервер (строка 15): Solicit->Advertise fec0::99,
        Request с этим адресом -> Reply + повторный периодический RA.
        Запрос валидируется: ff02::1:2, link-local источник, порты
        546->547, контрольная сумма UDP, Client Identifier и IA_NA на
        месте; чужой адрес в Request — молчание, а не Reply."""
        if len(segment) < 8:
            return None
        src_port, dst_port, length = (
            int.from_bytes(segment[i:i + 2], "big") for i in (0, 2, 4))
        if (src_port, dst_port) != (546, 547) or dst != ALL_SERVERS6:
            return None
        if src[0] != 0xFE or src[1] & 0xC0 != 0x80:
            return None
        if length < 8 or length > len(segment):
            return None
        segment = segment[:length]
        pseudo = src + dst + len(segment).to_bytes(4, "big") + bytes([0, 0, 0, 17])
        if checksum(pseudo + segment) != 0:
            self.errors.append("dhcpv6: bad UDP checksum from guest")
            return None
        msg = segment[8:]
        if len(msg) < 4 or msg[0] not in (1, 3):
            return None
        options = self._dhcp6_options(msg[4:])
        if options is None or 1 not in options or 3 not in options:
            return None  # без Client ID / IA_NA не отвечаем
        ia_na = options[3]
        if len(ia_na) < 12:
            return None
        iaid = ia_na[0:4]
        if msg[0] == 1:  # Solicit -> Advertise
            self.ipv6["solicit"] += 1
            reply_type = 2
        else:  # Request: внутри IA_NA обязан быть предложенный адрес
            nested = self._dhcp6_options(ia_na[12:])
            iaaddr = nested.get(5) if nested else None
            if iaaddr is None or iaaddr[:16] != DHCP6_ADDR:
                return None
            self.ipv6["request"] += 1
            self.ipv6["request_addr_ok"] = True
            reply_type = 7
        reply = bytearray([reply_type]) + msg[1:4]  # тот же transaction-id
        def opt(code, body):
            return code.to_bytes(2, "big") + len(body).to_bytes(2, "big") + body
        # Server Identifier (DUID-LL шлюза) + эхо Client Identifier.
        reply += opt(2, (3).to_bytes(2, "big") + (1).to_bytes(2, "big")
                     + GATEWAY_MAC)
        reply += opt(1, options[1])
        # IA_NA: IAID гостя, T1 1800 / T2 2880, IAADDR fec0::99.
        iaaddr = (DHCP6_ADDR + (3600).to_bytes(4, "big")
                  + (7200).to_bytes(4, "big"))
        reply += opt(3, iaid + (1800).to_bytes(4, "big")
                     + (2880).to_bytes(4, "big") + opt(5, iaaddr))
        # DNS-сервер, который гость просил опцией Option Request.
        reply += opt(23, GATEWAY_IP6)
        frame = _frame(src_mac, GATEWAY_MAC, ETH_IPV6,
                       _ipv6(GATEWAY_IP6, src, 17,
                             _udp6(GATEWAY_IP6, src, 547, 546, bytes(reply))))
        if reply_type != 7:
            return frame
        # Периодический RA роутера сразу после Reply (unsolicited, на
        # ff02::1, тот же префикс и M-флаг): гость обязан сохранить адрес
        # DHCPv6, а не откатиться на SLAAC. Порядок кадров сохраняется
        # транспортом, Reply обрабатывается гостем первым.
        self.ipv6["ra_repeat"] += 1
        repeat_ra = self._ra_frame(bytes.fromhex("333300000001"), ALL_NODES6)
        return [frame, repeat_ra]

    # -- транспорт: unix dgram для -netdev dgram, fallback UDP loopback --
    # Семантика одна: датаграмма = целый кадр Ethernet. Unix — основной;
    # если создание/bind AF_UNIX SOCK_DGRAM падает с OSError (облако аудита
    # запрещает такие сокеты), честно переключаемся на UDP 127.0.0.1 и
    # печатаем выбранный транспорт. Принуждение для проверки fallback:
    # QAH_LOCAL_NET_TRANSPORT=udp (или =unix — без fallback, ошибка наружу).

    def start(self):
        """Привязывает сокет ответчика; адрес — для аргументов QEMU."""
        forced = os.environ.get("QAH_LOCAL_NET_TRANSPORT", "auto").lower()
        if forced not in ("auto", "unix", "udp", "tcp"):
            raise ValueError(
                f"QAH_LOCAL_NET_TRANSPORT={forced!r}: "
                "ожидается auto|unix|udp|tcp")
        if forced == "udp":
            self._start_udp("принудительно QAH_LOCAL_NET_TRANSPORT=udp")
        elif forced == "tcp":
            self._start_tcp("принудительно QAH_LOCAL_NET_TRANSPORT=tcp")
        else:
            try:
                self._start_unix()
            except OSError as error:
                if forced == "unix":
                    raise
                self._start_fallback(f"AF_UNIX SOCK_DGRAM недоступен: {error}")
        if self.transport != "tcp":
            self._sock.settimeout(0.2)
        self._thread = threading.Thread(target=self._serve, daemon=True,
                                        name="local-net-responder")
        self._thread.start()
        return self

    def _start_fallback(self, reason):
        """UDP, если inet sendto разрешён; иначе TCP stream эквивалент.

        QEMU `-netdev dgram` inet держит неподключённый сокет и шлёт
        кадры гостя sendto; в окружениях с запретом inet sendto (EPERM,
        эта VM) кадры гостя до ответчика просто не доходят, что видно
        только по таймаутам гостя. Поэтому честно пробуем sendto сами:
        не работает — берём `-netdev socket,connect=` (TCP, кадры с
        4-байтным префиксом длины), семантика кадров та же.
        """
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            probe.sendto(b"", ("127.0.0.1", 9))  # discard, ответа не ждём
        except OSError as error:
            self._start_tcp(f"{reason}; inet sendto запрещён: {error}")
        else:
            self._start_udp(reason)
        finally:
            probe.close()

    def _start_tcp(self, reason):
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(0.2)
        self._listener = listener
        self.responder_addr = listener.getsockname()
        self.transport = "tcp"
        print(f"local-net transport: tcp stream "
              f"responder={self.responder_addr} ({reason})", flush=True)

    def _start_unix(self):
        self._workdir = tempfile.mkdtemp(prefix="cos-local-net-")
        self.qemu_path = os.path.join(self._workdir, "qemu.sock")
        self.responder_path = os.path.join(self._workdir, "responder.sock")
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        try:
            sock.bind(self.responder_path)
        except OSError:
            sock.close()
            self.qemu_path = self.responder_path = None
            raise
        self._sock = sock
        self.transport = "unix"
        print("local-net transport: unix dgram", flush=True)

    def _start_udp(self, reason):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        self.responder_addr = sock.getsockname()
        # Свободный порт для стороны QEMU: QEMU сам привяжет его при старте,
        # держать его здесь нельзя. Гонка минимальна (loopback, эфемерный).
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.bind(("127.0.0.1", 0))
        self.qemu_addr = probe.getsockname()
        probe.close()
        # connect + send, а не sendto: в ряде окружений (эта VM) хосту
        # запрещён sendto на неподключённом UDP-сокете (EPERM), а
        # подключённый сокет работает; QEMU dgram inet делает так же.
        sock.connect(self.qemu_addr)
        self._sock = sock
        self.transport = "udp"
        print(f"local-net transport: udp loopback "
              f"qemu={self.qemu_addr} responder={self.responder_addr} "
              f"({reason})", flush=True)

    @property
    def netdev(self):
        """Аргумент -netdev dgram: QEMU шлёт кадры гостя в наш сокет."""
        if self.transport == "tcp":
            return f"socket,id=net0,connect=127.0.0.1:{self.responder_addr[1]}"
        if self.transport == "udp":
            return ("dgram,id=net0,local.type=inet,local.host=127.0.0.1,"
                    f"local.port={self.qemu_addr[1]},"
                    "remote.type=inet,remote.host=127.0.0.1,"
                    f"remote.port={self.responder_addr[1]}")
        return (f"dgram,id=net0,local.type=unix,local.path={self.qemu_path},"
                f"remote.type=unix,remote.path={self.responder_path}")

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2)
        if self._sock:
            self._sock.close()
            self._sock = None
        for sock in (self._conn, self._listener):
            if sock:
                try:
                    sock.close()
                except OSError:
                    pass
        self._conn = self._listener = None

    def _serve(self):
        if self.transport == "tcp":
            return self._serve_tcp()
        target = self.qemu_addr if self.transport == "udp" else self.qemu_path
        while not self._stop.is_set():
            try:
                frame, peer = self._sock.recvfrom(65536)
            except socket.timeout:
                continue
            except OSError as error:
                if not self._stop.is_set():
                    self.errors.append(f"recv: {error}")
                return
            if self.transport == "udp" and peer != self.qemu_addr:
                continue  # чужие датаграммы на loopback — не кадры гостя
            for reply in self.handle_frame(frame):
                try:
                    if self.transport == "udp":
                        self._sock.send(reply)  # сокет подключён к QEMU
                    else:
                        self._sock.sendto(reply, target)
                except OSError as error:
                    self.errors.append(f"sendto qemu: {error}")

    def _serve_tcp(self):
        """TCP stream: QEMU подключается сам, кадр = u32be длина + кадр."""
        conn = None
        while not self._stop.is_set() and conn is None:
            try:
                conn, _peer = self._listener.accept()
            except socket.timeout:
                continue
            except OSError as error:
                if not self._stop.is_set():
                    self.errors.append(f"accept: {error}")
                return
        if conn is None:
            return
        self._conn = conn
        conn.settimeout(0.2)
        buffer = b""
        while not self._stop.is_set():
            try:
                chunk = conn.recv(65536)
            except socket.timeout:
                continue
            except OSError as error:
                if not self._stop.is_set():
                    self.errors.append(f"recv: {error}")
                return
            if not chunk:
                return  # QEMU закрыл соединение (конец фазы)
            buffer += chunk
            while len(buffer) >= 4:
                length = int.from_bytes(buffer[0:4], "big")
                if length > 65535:
                    self.errors.append(f"tcp frame length {length}")
                    return
                if len(buffer) < 4 + length:
                    break
                frame, buffer = buffer[4:4 + length], buffer[4 + length:]
                for reply in self.handle_frame(frame):
                    try:
                        conn.sendall(len(reply).to_bytes(4, "big") + reply)
                    except OSError as error:
                        self.errors.append(f"send qemu: {error}")
                        return
