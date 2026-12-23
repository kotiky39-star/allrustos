"""Локальная сеть главной фазы смоук-теста вместо QEMU user-mode (slirp).

Зачем не slirp: шаги nslookup/netdemo раньше ходили во внешний DNS через
slirp (10.0.2.3) и зависели от сети хоста, а в окружениях, где UDP-сокетам
хоста запрещён sendto, slirp вообще не может доставить датаграмму гостя
локальному ответчику. Здесь гость подключён через `-netdev dgram` на
unix-сокете: кадры Ethernet целиком приходят в этот процесс, и он честно
играет роль сети 10.0.2.0/24 — DHCP-сервер, шлюз (ARP/ICMP), IPv6-шлюз
(NDP/ICMPv6) и DNS-сервер 10.0.2.100. Значения аренды те же, что у slirp
(10.0.2.15/24, gw 10.0.2.2, dns 10.0.2.3), запросы гостя валидируются;
невалидный DNS-запрос ответа не получает. Фазы tcp и virtio-net по-прежнему
работают на slirp (hostfwd и virtio-net им нужны именно от QEMU).

DNS A-адрес — из TEST-NET-3 (RFC 5737, документационный диапазон): он не
может прийти из настоящего DNS, поэтому шаг проверяет точный адрес.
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

LOCAL_DNS_ANSWER = bytes([192, 0, 2, 123])
LOCAL_DNS_QUESTION = b"\x07example\x03com\x00\x00\x01\x00\x01"  # example.com A IN
# ID запросов: kernel dns.rs (nslookup) и userland netdemo.
LOCAL_DNS_QUERY_IDS = (0x434F, 0x1234)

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
    """Настоящий DNS-ответ на валидный запрос example.com A/IN, иначе None.

    Запрос проверяется целиком: известный ID, флаги RD без QR, QDCOUNT=1,
    остальные счётчики нулевые, вопрос — ровно example.com A/IN без хвоста.
    """
    if len(query) != 12 + len(LOCAL_DNS_QUESTION):
        return None
    query_id, flags, qd, an, ns, ar = (
        int.from_bytes(query[i:i + 2], "big") for i in range(0, 12, 2))
    if query_id not in LOCAL_DNS_QUERY_IDS:
        return None
    if flags != 0x0100 or (qd, an, ns, ar) != (1, 0, 0, 0):
        return None
    if query[12:] != LOCAL_DNS_QUESTION:
        return None
    header = b"".join(
        value.to_bytes(2, "big")
        for value in (query_id, 0x8180, 1, 1, 0, 0)  # QR+RD+RA, RCODE=0
    )
    answer = (
        b"\xc0\x0c"  # compression pointer на имя вопроса
        + (1).to_bytes(2, "big")  # TYPE A
        + (1).to_bytes(2, "big")  # CLASS IN
        + (60).to_bytes(4, "big")  # TTL
        + len(LOCAL_DNS_ANSWER).to_bytes(2, "big")
        + LOCAL_DNS_ANSWER
    )
    return header + LOCAL_DNS_QUESTION + answer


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
            reply_type = 5
        else:
            return None
        reply = bytearray(240)
        reply[0] = 2  # BOOTREPLY
        reply[1] = 1
        reply[2] = 6
        reply[4:8] = data[4:8]  # xid
        reply[10:12] = data[10:12]  # flags (broadcast)
        reply[16:20] = GUEST_IP  # yiaddr
        reply[20:24] = GATEWAY_IP  # siaddr
        reply[28:34] = src_mac  # chaddr
        reply[236:240] = bytes.fromhex("63825363")
        for code, value in (
            (53, bytes([reply_type])),
            (54, GATEWAY_IP),
            (51, (86400).to_bytes(4, "big")),  # аренда
            (58, (43200).to_bytes(4, "big")),  # T1
            (59, (75600).to_bytes(4, "big")),  # T2
            (1, NETMASK),
            (3, GATEWAY_IP),
            (6, DHCP_DNS_IP),
        ):
            reply += bytes([code, len(value)]) + value
        reply += b"\xff"
        return _frame(src_mac, GATEWAY_MAC, ETH_IPV4,
                      _ipv4(GATEWAY_IP, b"\xff" * 4, 17,
                            _udp(GATEWAY_IP, b"\xff" * 4, 67, 68, bytes(reply))))

    def _ipv6_frame(self, src_mac, packet):
        if len(packet) < 40 or packet[0] >> 4 != 6 or packet[6] != 58:
            return None
        length = int.from_bytes(packet[4:6], "big")
        if 40 + length > len(packet):
            return None
        src, dst, msg = packet[8:24], packet[24:40], packet[40:40 + length]
        if len(msg) < 4:
            return None
        pseudo = src + dst + len(msg).to_bytes(4, "big") + bytes([0, 0, 0, 58])
        if checksum(pseudo + msg) != 0:
            return None
        if msg[0] == 135 and len(msg) >= 24 and msg[8:24] == GATEWAY_IP6:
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
        if msg[0] == 128 and dst == GATEWAY_IP6 and len(msg) >= 8:
            reply = bytearray(msg)
            reply[0] = 129  # echo reply; id/seq/данные — как в запросе
            return _frame(src_mac, GATEWAY_MAC, ETH_IPV6,
                          _ipv6(GATEWAY_IP6, src, 58,
                                _icmp6(GATEWAY_IP6, src, bytes(reply))))
        return None

    # -- транспорт: unix dgram для -netdev dgram ---------------------------

    def start(self):
        """Привязывает сокет ответчика; пути — для аргументов QEMU."""
        workdir = tempfile.mkdtemp(prefix="cos-local-net-")
        self.qemu_path = os.path.join(workdir, "qemu.sock")
        self.responder_path = os.path.join(workdir, "responder.sock")
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self._sock.bind(self.responder_path)
        self._sock.settimeout(0.2)
        self._thread = threading.Thread(target=self._serve, daemon=True,
                                        name="local-net-responder")
        self._thread.start()
        return self

    @property
    def netdev(self):
        """Аргумент -netdev dgram: QEMU шлёт кадры гостя в наш сокет."""
        return (f"dgram,id=net0,local.type=unix,local.path={self.qemu_path},"
                f"remote.type=unix,remote.path={self.responder_path}")

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2)
        if self._sock:
            self._sock.close()

    def _serve(self):
        while not self._stop.is_set():
            try:
                frame = self._sock.recv(65536)
            except socket.timeout:
                continue
            except OSError as error:
                if not self._stop.is_set():
                    self.errors.append(f"recv: {error}")
                return
            for reply in self.handle_frame(frame):
                try:
                    self._sock.sendto(reply, self.qemu_path)
                except OSError as error:
                    self.errors.append(f"sendto qemu: {error}")
