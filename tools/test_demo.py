"""Хост-тесты журналов demo, приглашения shell и локальной сети; без гостя."""
import os
import socket
from types import SimpleNamespace
import unittest
from unittest import mock

from boot_health_smoke import READY as HEALTH_READY, ROOT as HEALTH_ROOT, TIMEOUT as HEALTH_TIMEOUT, _finished
from shell_prompt import ROOT_PROMPT_EXPECT, root_prompt_after, starts_root_prompt
from local_net import (
    ALL_NODES6, ALL_ROUTERS6, ALL_SERVERS6, DHCP6_ADDR, GATEWAY_IP6,
    LOCAL_DNS_QUESTION, SLAAC_PREFIX6, LocalNet, checksum, local_dns_response,
)
from smoketest import ANSI, DUMP_TAIL_PROMPT, Machine, demo_error
from wp166_preview_smoke import BAD as PREVIEW_BAD, _expect_return


def sample(count):
    # Потоки перемежаются, меняют CPU, после Z идут числовые имена.
    rows = []
    for step in (1, 2, 3, 4):
        for i in reversed(range(count)):
            label = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"[i] if i < 26 else str(i + 1)
            rows.append(f"  [thread {label} pid {10+i} cpu {step % 2}] step {step} at tick {step+10}")
    rows.append(f"all demo threads finished: {count}")
    return "\n".join(rows)


class DemoTest(unittest.TestCase):
    def test_complete(self):
        for cpus, threads in ((2, 3), (4, 4), (8, 8), (9, 9), (27, 27), (32, 32)):
            with self.subTest(cpus=cpus):
                self.assertIsNone(demo_error(sample(threads), cpus))

    def test_old_cap_even_with_success_message(self):
        self.assertIsNotNone(demo_error(sample(8).replace("finished: 8", "finished: 9"), 9))

    def test_malformed(self):
        good = sample(8)
        bad = [
            good.replace("cpu 1", "cpu 0"),
            good.replace("cpu 1", "cpu 8", 1),
            good.replace("pid 11", "pid 10"),
            good.replace("pid 11", "pid 30", 1),
            good.replace("pid 11", "pid 0"),
            good.replace("thread A ", "thread G "),
            good.replace("step 2", "step 3", 1),
            good.replace("step 4", "step 5", 1),
            good.replace("finished: 8", "finished: 7"),
            good.replace("at tick", "?", 1),
            "demo: wait failed\n" + good,
            "\n".join(good.splitlines()[1:]),
            "\n".join(good.splitlines()[:-1]),
            good.splitlines()[0] + "\n" + good,
        ]
        for i, text in enumerate(bad):
            with self.subTest(case=i):
                self.assertIsNotNone(demo_error(text, 8))


class Transcript:
    """Реальные методы проверки журнала без создания Machine и запуска QEMU."""
    proc = SimpleNamespace(poll=lambda: 0)
    wp86_slow_profile = 0
    offset = 0
    wait_for = Machine.wait_for
    matches = Machine.matches

    def __init__(self, data):
        self.data = data

    def text(self):
        return ANSI.sub(b"", self.data).decode("utf-8", "replace")


class ShellPromptTest(unittest.TestCase):
    def test_root_prompt_in_plain_and_ansi_logs(self):
        for name in (b"qah", b"cos"):
            for prompt in (name + b":/$ ", b"\x1b[1;32m" + name + b"\x1b[0m:\x1b[1;34m/\x1b[0m$ "):
                with self.subTest(prompt=prompt):
                    log = Transcript(b"boot\r\n" + prompt)
                    self.assertTrue(log.wait_for(ROOT_PROMPT_EXPECT, 1))
                    self.assertTrue(starts_root_prompt(log.text().splitlines()[-1]))

    def test_root_prompt_is_not_a_substring_or_another_directory(self):
        for row in (b"myqah:/$ ", b"not-cos:/$ ", b"qah:/docs$ ", b"cos:/docs$ ",
                    b"qah:/$not-a-prompt", b"cos:/$not-a-prompt"):
            with self.subTest(row=row):
                log = Transcript(b"boot\n" + row)
                self.assertFalse(log.wait_for(ROOT_PROMPT_EXPECT, 1))
                self.assertFalse(starts_root_prompt(log.text().splitlines()[-1]))

    def test_prompt_must_follow_result_and_keep_requested_anchor(self):
        strict = root_prompt_after("re:^exact result$", at_line_start=True)
        pipeline = root_prompt_after(r"re:^hello\.elf$")
        for name in (b"qah", b"cos"):
            root = name + b":/$ "
            with self.subTest(name=name):
                self.assertTrue(Transcript(b"exact result\n" + root).matches(strict))
                self.assertFalse(Transcript(root + b"\nexact result").matches(strict))
                self.assertFalse(Transcript(b"exact result\ninline " + root).matches(strict))
                self.assertTrue(Transcript(b"hello.elf\n" + root).matches(pipeline))
                self.assertFalse(Transcript(root + b"\nhello.elf\n").matches(pipeline))

    def test_boot_health_return_for_both_names(self):
        prefix = (HEALTH_ROOT + "\n" + HEALTH_READY + "\n" + HEALTH_TIMEOUT + "\n").encode()
        for root in (b"qah:/$ ", b"cos:/$ "):
            with self.subTest(root=root):
                self.assertTrue(_finished(Transcript(prefix + b"[exit code 3]\n" + root), HEALTH_TIMEOUT, 3))
                self.assertFalse(_finished(Transcript(prefix + b"[exit code 2]\n" + root), HEALTH_TIMEOUT, 3))
                self.assertFalse(_finished(Transcript(root + b"\n" + prefix + b"[exit code 3]\n"), HEALTH_TIMEOUT, 3))

    def test_assistant_preview_return_for_both_names(self):
        prefix = (PREVIEW_BAD + "\n").encode()
        for root in (b"qah:/$ ", b"cos:/$ "):
            with self.subTest(root=root):
                self.assertTrue(_expect_return(Transcript(prefix + b"[exit code 2]\n" + root), PREVIEW_BAD, 2))
                self.assertFalse(_expect_return(Transcript(prefix + b"[exit code 3]\n" + root), PREVIEW_BAD, 2))
                self.assertFalse(_expect_return(Transcript(root + b"\n" + prefix + b"[exit code 2]\n"), PREVIEW_BAD, 2))

    def test_dump_tail_distinguishes_the_recorded_command(self):
        for root in (b"qah:/$ ", b"cos:/$ "):
            with self.subTest(root=root):
                self.assertTrue(Transcript(b"    | " + root + b"crash panic\n").matches(DUMP_TAIL_PROMPT))
                self.assertFalse(Transcript(root + b"crash panic\n").matches(DUMP_TAIL_PROMPT))
                self.assertFalse(Transcript(b"    | " + root + b"another command\n").matches(DUMP_TAIL_PROMPT))


def dns_query(query_id=0x434F, flags=0x0100, counts=(1, 0, 0, 0),
              question=LOCAL_DNS_QUESTION):
    header = b"".join(
        value.to_bytes(2, "big") for value in (query_id, flags, *counts))
    return header + question


class LocalNetTest(unittest.TestCase):
    def test_response_is_exact_dns_answer(self):
        for query_id in (0x434F, 0x1234):
            with self.subTest(query_id=hex(query_id)):
                response = local_dns_response(dns_query(query_id))
                self.assertEqual(
                    response,
                    query_id.to_bytes(2, "big")
                    + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"
                    + LOCAL_DNS_QUESTION
                    + b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04"
                    + bytes([192, 0, 2, 123]),
                )

    def test_invalid_queries_get_no_response(self):
        bad = [
            dns_query(query_id=0x9999),
            dns_query(flags=0x8100),  # QR: это уже ответ, а не запрос
            dns_query(flags=0x0000),  # без RD
            dns_query(counts=(1, 1, 0, 0)),
            dns_query(counts=(0, 0, 0, 0)),
            dns_query(question=b"\x07example\x03org\x00\x00\x01\x00\x01"),
            dns_query(question=b"\x07example\x03com\x00\x00\x10\x00\x01"),  # TXT
            dns_query(question=b"\x07example\x03net\x00\x00\x1c\x00\x01"),  # AAAA .net
            dns_query(query_id=0x1234,
                      question=b"\x07example\x03com\x00\x00\x1c\x00\x01"),  # AAAA не kernel ID
            dns_query() + b"\x00",  # хвост после вопроса
            dns_query()[:-1],  # обрезанный вопрос
            b"",
        ]
        for query in bad:
            with self.subTest(query=query.hex()):
                self.assertIsNone(local_dns_response(query))

    def test_frame_level_dhcp_arp_icmp_ndp_dns(self):
        # Кадры гостя как в главной фазе: DHCP DORA, ARP шлюза и DNS,
        # ICMP echo, NDP NS, ICMPv6 echo, DNS-запросы nslookup и netdemo.
        net = LocalNet()
        guest_mac = bytes.fromhex("525400123456")
        guest_ip = bytes([10, 0, 2, 15])

        def frame(dst_mac, ethertype, payload):
            return (dst_mac + guest_mac + ethertype.to_bytes(2, "big")
                    + payload).ljust(60, b"\x00")

        def ipv4(src, dst, proto, payload):
            header = bytearray(20)
            header[0] = 0x45
            header[2:4] = (20 + len(payload)).to_bytes(2, "big")
            header[8] = 64
            header[9] = proto
            header[12:16] = src
            header[16:20] = dst
            header[10:12] = checksum(bytes(header)).to_bytes(2, "big")
            return bytes(header) + payload

        def udp(src, dst, src_port, dst_port, data):
            segment = bytearray(8 + len(data))
            segment[0:2] = src_port.to_bytes(2, "big")
            segment[2:4] = dst_port.to_bytes(2, "big")
            segment[4:6] = len(segment).to_bytes(2, "big")
            segment[8:] = data
            return ipv4(src, dst, 17, bytes(segment))

        def dhcp(msg_type, extra=b""):
            packet = bytearray(240)
            packet[0] = 1
            packet[1] = 1
            packet[2] = 6
            packet[4:8] = (0x434F5301).to_bytes(4, "big")
            packet[10:12] = b"\x80\x00"
            packet[28:34] = guest_mac
            packet[236:240] = bytes.fromhex("63825363")
            packet += bytes([53, 1, msg_type]) + extra + b"\xff"
            return frame(b"\xff" * 6, 0x0800,
                         udp(bytes(4), b"\xff" * 4, 68, 67, bytes(packet)))

        offer = net.handle_frame(dhcp(1))
        self.assertEqual(len(offer), 1)
        self.assertIn(guest_ip, offer[0])  # yiaddr
        # Опция DNS: основной молчит, резервный отвечает (строка 14).
        self.assertIn(bytes([6, 8, 10, 0, 2, 3, 10, 0, 2, 100]), offer[0])
        self.assertIn(bytes([51, 4, 0, 0, 0, 16]), offer[0])  # аренда 16 с
        request = dhcp(3, bytes([50, 4]) + guest_ip
                       + bytes([54, 4, 10, 0, 2, 2]))
        # Первый REQUEST — NAK, гость начинает выбор заново (строка 14).
        nak = net.handle_frame(request)
        self.assertEqual(len(nak), 1)
        self.assertIn(bytes([53, 1, 6]), nak[0])  # DHCPNAK
        ack = net.handle_frame(request)
        self.assertEqual(len(ack), 1)
        self.assertIn(bytes([53, 1, 5]), ack[0])  # DHCPACK
        # Продление (ciaddr, без опций 50/54) подтверждается сразу.
        renew = bytearray(240)
        renew[0] = 1
        renew[1] = 1
        renew[2] = 6
        renew[4:8] = (0x434F5301).to_bytes(4, "big")
        renew[12:16] = guest_ip
        renew[28:34] = guest_mac
        renew[236:240] = bytes.fromhex("63825363")
        renew += bytes([53, 1, 3, 255])
        ack = net.handle_frame(frame(b"\xff" * 6, 0x0800,
                                     udp(guest_ip, bytes([10, 0, 2, 2]),
                                         68, 67, bytes(renew))))
        self.assertEqual(len(ack), 1)
        self.assertIn(bytes([53, 1, 5]), ack[0])  # DHCPACK на продление
        # Чужую аренду не подтверждаем.
        self.assertEqual(net.handle_frame(
            dhcp(3, bytes([50, 4, 10, 0, 2, 99]))), [])

        for target in (bytes([10, 0, 2, 2]), bytes([10, 0, 2, 100])):
            arp = ((1).to_bytes(2, "big") + (0x0800).to_bytes(2, "big")
                   + bytes([6, 4]) + (1).to_bytes(2, "big")
                   + guest_mac + guest_ip + bytes(6) + target)
            reply = net.handle_frame(frame(b"\xff" * 6, 0x0806, arp))
            self.assertEqual(len(reply), 1)
            self.assertEqual(reply[0][0:6], guest_mac)
            self.assertIn(target, reply[0])

        echo = bytearray(24)
        echo[0] = 8
        echo[4:6] = (0x0C05).to_bytes(2, "big")
        echo[6:8] = (7).to_bytes(2, "big")
        echo[8:] = b"COS-ping-0123456"
        echo[2:4] = checksum(bytes(echo)).to_bytes(2, "big")
        reply = net.handle_frame(frame(bytes(6), 0x0800,
                                       ipv4(guest_ip, bytes([10, 0, 2, 2]),
                                            1, bytes(echo))))
        self.assertEqual(len(reply), 1)
        self.assertEqual(reply[0][14 + 20], 0)  # ICMP echo reply
        self.assertEqual(checksum(reply[0][14 + 20:14 + 20 + 24]), 0)

        guest_ip6 = bytes.fromhex("fec00000000000000000000000000015")

        def ipv6(dst, msg):
            pseudo = (guest_ip6 + dst + len(msg).to_bytes(4, "big")
                      + bytes([0, 0, 0, 58]))
            msg = bytearray(msg)
            msg[2:4] = checksum(pseudo + bytes(msg)).to_bytes(2, "big")
            header = bytearray(40)
            header[0] = 0x60
            header[4:6] = len(msg).to_bytes(2, "big")
            header[6] = 58
            header[7] = 255
            header[8:24] = guest_ip6
            header[24:40] = dst
            return frame(bytes.fromhex("3333ff000002"), 0x86DD,
                         bytes(header) + bytes(msg))

        ns = bytearray(32)
        ns[0] = 135
        ns[8:24] = GATEWAY_IP6
        ns[24] = 1
        ns[25] = 1
        ns[26:32] = guest_mac
        solicited = bytes.fromhex("ff0200000000000000000001ff000002")
        reply = net.handle_frame(ipv6(solicited, bytes(ns)))
        self.assertEqual(len(reply), 1)
        self.assertEqual(reply[0][14 + 40], 136)  # Neighbor Advertisement

        echo6 = bytearray(16)
        echo6[0] = 128
        echo6[4:6] = (1).to_bytes(2, "big")
        echo6[6:8] = (3).to_bytes(2, "big")
        echo6[8:] = b"COS ping"
        reply = net.handle_frame(ipv6(GATEWAY_IP6, bytes(echo6)))
        self.assertEqual(len(reply), 1)
        self.assertEqual(reply[0][14 + 40], 129)  # ICMPv6 echo reply

        for query_id in (0x434F, 0x1234):
            reply = net.handle_frame(frame(
                bytes(6), 0x0800,
                udp(guest_ip, bytes([10, 0, 2, 100]), 49152, 53,
                    dns_query(query_id))))
            self.assertEqual(len(reply), 1)
            self.assertIn(local_dns_response(dns_query(query_id)), reply[0])
        self.assertEqual(net.seen_ids, [0x434F, 0x1234])
        # AAAA example.com и потеря первого запроса example.net (строка 14).
        aaaa = dns_query(
            question=b"\x07example\x03com\x00\x00\x1c\x00\x01")
        reply = net.handle_frame(frame(
            bytes(6), 0x0800,
            udp(guest_ip, bytes([10, 0, 2, 100]), 49152, 53, aaaa)))
        self.assertEqual(len(reply), 1)
        self.assertIn(bytes.fromhex("20010db8000000000000000000000123"),
                      reply[0])
        dotnet = dns_query(
            question=b"\x07example\x03net\x00\x00\x01\x00\x01")
        self.assertEqual(net.handle_frame(frame(
            bytes(6), 0x0800,
            udp(guest_ip, bytes([10, 0, 2, 100]), 49152, 53, dotnet))), [])
        reply = net.handle_frame(frame(
            bytes(6), 0x0800,
            udp(guest_ip, bytes([10, 0, 2, 100]), 49152, 53, dotnet)))
        self.assertEqual(len(reply), 1)
        self.assertIn(bytes([192, 0, 2, 124]), reply[0])
        self.assertEqual(net.errors, [])
        # Невалидный DNS-запрос: ответа нет, ошибка записана.
        self.assertEqual(net.handle_frame(frame(
            bytes(6), 0x0800,
            udp(guest_ip, bytes([10, 0, 2, 100]), 49152, 53,
                dns_query(query_id=0x9999)))), [])
        self.assertEqual(len(net.errors), 1)

    def test_frame_level_ra_slaac_dhcpv6(self):
        # Строка 15: кадры гостя как в главной фазе — RS с link-local,
        # DHCPv6 Solicit/Request на ff02::1:2, DAD-пробы с src ::.
        net = LocalNet()
        guest_mac = bytes.fromhex("525400123456")
        link_local = bytes.fromhex("fe80000000000000505400fffe123456")

        def frame6(src, dst, next_header, payload):
            header = bytearray(40)
            header[0] = 0x60
            header[4:6] = len(payload).to_bytes(2, "big")
            header[6] = next_header
            header[7] = 255
            header[8:24] = src
            header[24:40] = dst
            eth = (bytes.fromhex("333300000002") + guest_mac
                   + (0x86DD).to_bytes(2, "big"))
            return (eth + bytes(header) + payload).ljust(60, b"\x00")

        def icmp6(src, dst, msg):
            msg = bytearray(msg)
            pseudo = src + dst + len(msg).to_bytes(4, "big") + bytes([0, 0, 0, 58])
            msg[2:4] = checksum(pseudo + bytes(msg)).to_bytes(2, "big")
            return bytes(msg)

        # RS -> RA: M-флаг, автономный fec0::/64 valid 3600, сумма верна.
        rs = bytearray(16)
        rs[0] = 133
        rs[8:16] = bytes([1, 1]) + guest_mac
        reply = net.handle_frame(frame6(
            link_local, ALL_ROUTERS6, 58, icmp6(link_local, ALL_ROUTERS6, rs)))
        self.assertEqual(len(reply), 1)
        ra = reply[0][14 + 40:14 + 40 + 56]
        self.assertEqual(reply[0][14 + 8:14 + 24], GATEWAY_IP6)
        self.assertEqual(reply[0][14 + 24:14 + 40], link_local)
        self.assertEqual((ra[0], ra[5]), (134, 0x80))  # RA, M=1
        self.assertEqual(ra[16:24], bytes([1, 1]) + bytes.fromhex("52550a000202"))
        self.assertEqual(ra[24:28], bytes([3, 4, 64, 0xC0]))
        self.assertEqual(int.from_bytes(ra[28:32], "big"), 3600)
        self.assertEqual(ra[40:56], SLAAC_PREFIX6)
        pseudo = (GATEWAY_IP6 + link_local + len(ra).to_bytes(4, "big")
                  + bytes([0, 0, 0, 58]))
        self.assertEqual(checksum(pseudo + ra), 0)
        # RS с чужим SLLA ответа не получает.
        bad_rs = bytearray(rs)
        bad_rs[15] ^= 0xFF
        self.assertEqual(net.handle_frame(frame6(
            link_local, ALL_ROUTERS6, 58,
            icmp6(link_local, ALL_ROUTERS6, bad_rs))), [])

        def dhcp6(kind, xid, addr=None):
            msg = bytearray([kind]) + xid.to_bytes(3, "big")
            def opt(code, body):
                return (code.to_bytes(2, "big")
                        + len(body).to_bytes(2, "big") + body)
            msg += opt(1, (3).to_bytes(2, "big") + (1).to_bytes(2, "big")
                       + guest_mac)
            ia = (1).to_bytes(4, "big") + bytes(8)
            if addr is not None:
                ia += opt(5, addr + (3600).to_bytes(4, "big")
                          + (7200).to_bytes(4, "big"))
            msg += opt(3, ia)
            segment = bytearray(8 + len(msg))
            segment[0:2] = (546).to_bytes(2, "big")
            segment[2:4] = (547).to_bytes(2, "big")
            segment[4:6] = len(segment).to_bytes(2, "big")
            segment[8:] = msg
            pseudo = (link_local + ALL_SERVERS6
                      + len(segment).to_bytes(4, "big") + bytes([0, 0, 0, 17]))
            segment[6:8] = checksum(pseudo + bytes(segment)).to_bytes(2, "big")
            return frame6(link_local, ALL_SERVERS6, 17, bytes(segment))

        # Solicit -> Advertise с IAADDR fec0::99 и тем же transaction-id.
        reply = net.handle_frame(dhcp6(1, 0x515101))
        self.assertEqual(len(reply), 1)
        self.assertEqual(reply[0][14 + 40 + 8], 2)  # Advertise
        self.assertEqual(reply[0][14 + 40 + 9:14 + 40 + 12],
                         (0x515101).to_bytes(3, "big"))
        self.assertIn(DHCP6_ADDR, reply[0])
        # Request чужого адреса — молчание; предложенного — Reply, а сразу
        # за ним повторный периодический RA (unsolicited на ff02::1, тот
        # же префикс и M-флаг): гость обязан сохранить адрес DHCPv6.
        wrong = bytes.fromhex("fec00000000000000000000000000098")
        self.assertEqual(net.handle_frame(dhcp6(3, 0x515102, wrong)), [])
        reply = net.handle_frame(dhcp6(3, 0x515103, DHCP6_ADDR))
        self.assertEqual(len(reply), 2)
        self.assertEqual(reply[0][14 + 40 + 8], 7)  # Reply первым кадром
        self.assertIn(DHCP6_ADDR, reply[0])
        repeat = reply[1]
        self.assertEqual(repeat[0:6], bytes.fromhex("333300000001"))
        self.assertEqual(repeat[14 + 8:14 + 24], GATEWAY_IP6)
        self.assertEqual(repeat[14 + 24:14 + 40], ALL_NODES6)
        ra = repeat[14 + 40:14 + 40 + 56]
        self.assertEqual((ra[0], ra[5]), (134, 0x80))  # RA, M=1
        self.assertEqual(ra[24:28], bytes([3, 4, 64, 0xC0]))
        self.assertEqual(int.from_bytes(ra[28:32], "big"), 3600)
        self.assertEqual(ra[40:56], SLAAC_PREFIX6)
        pseudo = (GATEWAY_IP6 + ALL_NODES6 + len(ra).to_bytes(4, "big")
                  + bytes([0, 0, 0, 58]))
        self.assertEqual(checksum(pseudo + ra), 0)

        # DAD-пробы (NS src ::) записываются, ответа на них нет.
        for target in (bytes.fromhex("fec0000000000000505400fffe123456"),
                       DHCP6_ADDR):
            ns = bytearray(32)
            ns[0] = 135
            ns[8:24] = target
            ns[24:32] = bytes([1, 1]) + guest_mac
            solicited = bytes.fromhex("ff0200000000000000000001ff000099")
            self.assertEqual(net.handle_frame(frame6(
                bytes(16), solicited, 58, icmp6(bytes(16), solicited, ns))), [])
        self.assertEqual(net.ipv6["rs"], 1)
        self.assertEqual(net.ipv6["ra"], 2)  # ответ на RS + повторный после Reply
        self.assertEqual(net.ipv6["ra_repeat"], 1)
        self.assertEqual(net.ipv6["solicit"], 1)
        self.assertEqual(net.ipv6["request"], 1)
        self.assertTrue(net.ipv6["request_addr_ok"])
        self.assertEqual(len(net.ipv6["dad"]), 2)
        self.assertEqual(net.errors, [])

    def test_udp_fallback_transport(self):
        # Аудит P1: AF_UNIX SOCK_DGRAM может быть запрещён окружением;
        # принудительный UDP loopback обязан нести те же кадры Ethernet.
        with mock.patch.dict(os.environ,
                             {"QAH_LOCAL_NET_TRANSPORT": "udp"}):
            net = LocalNet().start()
        try:
            self.assertEqual(net.transport, "udp")
            self.assertIn("local.type=inet,local.host=127.0.0.1", net.netdev)
            self.assertIn(f"remote.port={net.responder_addr[1]}", net.netdev)
            qemu = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            qemu.bind(net.qemu_addr)
            qemu.settimeout(2)
            qemu.connect(net.responder_addr)
            mac = bytes.fromhex("525400123456")
            arp = ((1).to_bytes(2, "big") + (0x0800).to_bytes(2, "big")
                   + bytes([6, 4]) + (1).to_bytes(2, "big") + mac
                   + bytes([10, 0, 2, 15]) + bytes(6)
                   + bytes([10, 0, 2, 2]))
            frame = (b"\xff" * 6 + mac + (0x0806).to_bytes(2, "big")
                     + arp).ljust(60, b"\x00")
            qemu.send(frame)
            self.assertEqual(len(qemu.recv(65536)), 60)  # ARP reply шлюза
            qemu.close()
            self.assertEqual(net.errors, [])
        finally:
            net.stop()
        with mock.patch.dict(os.environ,
                             {"QAH_LOCAL_NET_TRANSPORT": "bogus"}):
            with self.assertRaises(ValueError):
                LocalNet().start()

    def test_tcp_fallback_transport(self):
        # Если запрещены и AF_UNIX, и inet sendto (QEMU dgram inet),
        # эквивалент — TCP stream с префиксом длины кадра.
        with mock.patch.dict(os.environ,
                             {"QAH_LOCAL_NET_TRANSPORT": "tcp"}):
            net = LocalNet().start()
        try:
            self.assertEqual(net.transport, "tcp")
            self.assertEqual(
                net.netdev,
                f"socket,id=net0,connect=127.0.0.1:{net.responder_addr[1]}")
            qemu = socket.create_connection(net.responder_addr, timeout=2)
            qemu.settimeout(2)
            mac = bytes.fromhex("525400123456")
            arp = ((1).to_bytes(2, "big") + (0x0800).to_bytes(2, "big")
                   + bytes([6, 4]) + (1).to_bytes(2, "big") + mac
                   + bytes([10, 0, 2, 15]) + bytes(6)
                   + bytes([10, 0, 2, 2]))
            frame = (b"\xff" * 6 + mac + (0x0806).to_bytes(2, "big")
                     + arp).ljust(60, b"\x00")
            qemu.sendall(len(frame).to_bytes(4, "big") + frame)
            header = qemu.recv(4)
            length = int.from_bytes(header, "big")
            self.assertEqual(length, 60)
            self.assertEqual(len(qemu.recv(length)), 60)
            qemu.close()
            self.assertEqual(net.errors, [])
        finally:
            net.stop()

    def test_tcp_peer_loss_reorder_timewait(self):
        # TCP-пир строки 14 кадрами: SYN с опциями, потеря первого
        # сегмента, SACK на будущие, ретрансмиссия, ответ с перестановкой,
        # FIN пира и его ретрансмиссия для TIME_WAIT гостя.
        net = LocalNet()
        guest_mac = bytes.fromhex("525400123456")
        guest_ip = bytes([10, 0, 2, 15])
        peer_ip = bytes([10, 0, 2, 100])

        def frame(payload):
            return (bytes(6) + guest_mac + (0x0800).to_bytes(2, "big")
                    + payload).ljust(60, b"\x00")

        def seg(seq, ack, flags, options=b"", data=b""):
            opt = options.ljust((len(options) + 3) // 4 * 4, b"\x01")
            tcp = bytearray(20 + len(opt) + len(data))
            tcp[0:2] = (49152).to_bytes(2, "big")
            tcp[2:4] = (8080).to_bytes(2, "big")
            tcp[4:8] = seq.to_bytes(4, "big")
            tcp[8:12] = ack.to_bytes(4, "big")
            tcp[12] = ((20 + len(opt)) // 4) << 4
            tcp[13] = flags
            tcp[14:16] = (32768).to_bytes(2, "big")
            tcp[20:20 + len(opt)] = opt
            tcp[20 + len(opt):] = data
            pseudo = guest_ip + peer_ip + bytes([0, 6]) + len(tcp).to_bytes(2, "big")
            tcp[16:18] = checksum(pseudo + bytes(tcp)).to_bytes(2, "big")
            header = bytearray(20)
            header[0] = 0x45
            header[2:4] = (20 + len(tcp)).to_bytes(2, "big")
            header[8] = 64
            header[9] = 6
            header[12:16] = guest_ip
            header[16:20] = peer_ip
            header[10:12] = checksum(bytes(header)).to_bytes(2, "big")
            return frame(bytes(header) + bytes(tcp))

        def parse(reply):
            tcp = reply[14 + 20:]
            off = (tcp[12] >> 4) * 4
            return {
                "seq": int.from_bytes(tcp[4:8], "big"),
                "ack": int.from_bytes(tcp[8:12], "big"),
                "flags": tcp[13],
                "options": tcp[20:off],
                "data": tcp[off:].rstrip(b"\x00") if len(tcp) > off else b"",
                "raw_data": tcp[off:],
            }

        isn = 0x1000
        syn_opts = (bytes([2, 4]) + (1460).to_bytes(2, "big")
                    + bytes([4, 2, 3, 3, 2, 1]))
        replies = net.handle_frame(seg(isn, 0, 0x02, syn_opts))
        self.assertEqual(len(replies), 1)
        synack = parse(replies[0])
        self.assertEqual(synack["flags"], 0x12)
        self.assertEqual(synack["ack"], isn + 1)
        self.assertIn(bytes([2, 4, 0x02, 0x00]), synack["options"])  # MSS 512
        peer_isn = synack["seq"]
        self.assertEqual(net.handle_frame(
            seg(isn + 1, peer_isn + 1, 0x10)), [])

        pattern = bytes((i * 7 + 3) & 0xFF for i in range(8192))
        base = isn + 1
        # Первый сегмент пир теряет молча.
        self.assertEqual(net.handle_frame(
            seg(base, peer_isn + 1, 0x18, data=pattern[:512])), [])
        # Будущие сегменты: dupACK с SACK-блоком.
        for idx in (1, 2, 3):
            replies = net.handle_frame(seg(
                base + idx * 512, peer_isn + 1, 0x18,
                data=pattern[idx * 512:(idx + 1) * 512]))
            self.assertEqual(len(replies), 1)
            dup = parse(replies[0])
            self.assertEqual(dup["ack"], base)
            self.assertIn(bytes([5, 10]), dup["options"])  # SACK, 1 блок
        # Ретрансмиссия дырки: кумулятивный ACK на 2048.
        replies = net.handle_frame(
            seg(base, peer_isn + 1, 0x18, data=pattern[:512]))
        self.assertEqual(parse(replies[0])["ack"], base + 2048)
        # Остаток потока; на последнем — ответ с перестановкой сегментов.
        replies = []
        for idx in range(4, 16):
            replies = net.handle_frame(seg(
                base + idx * 512, peer_isn + 1, 0x18,
                data=pattern[idx * 512:(idx + 1) * 512]))
        self.assertTrue(net.tcp["pattern_ok"])
        self.assertTrue(net.tcp["retransmit_seen"])
        data_replies = [parse(r) for r in replies if parse(r)["flags"] & 0x08]
        self.assertEqual([r["seq"] for r in data_replies],
                         [peer_isn + 1 + idx * 512
                          for idx in (1, 2, 3, 0, 4, 5, 6, 7)])
        # SACK гостя по перестановке фиксируется.
        sack = bytes([5, 10]) + (peer_isn + 1 + 512).to_bytes(4, "big") \
            + (peer_isn + 1 + 2048).to_bytes(4, "big")
        net.handle_frame(seg(base + 8192, peer_isn + 1, 0x10, sack))
        self.assertTrue(net.tcp["sack_from_guest"])
        # FIN гостя: ACK + FIN пира; ACK FIN -> ретрансмиссия FIN;
        # повторный ACK (TIME_WAIT гостя) фиксируется.
        replies = net.handle_frame(
            seg(base + 8192, peer_isn + 1 + 4096, 0x11))
        self.assertEqual(len(replies), 2)
        peer_fin = peer_isn + 1 + 4096
        replies = net.handle_frame(
            seg(base + 8193, peer_fin + 1, 0x10))
        self.assertEqual(len(replies), 1)
        self.assertEqual(parse(replies[0])["flags"], 0x11)  # FIN ещё раз
        self.assertEqual(net.handle_frame(
            seg(base + 8193, peer_fin + 1, 0x10)), [])
        self.assertTrue(net.tcp["timewait_reack"])
        self.assertEqual(net.errors, [])


if __name__ == "__main__":
    unittest.main()
