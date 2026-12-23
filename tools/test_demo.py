"""Хост-тесты журналов demo, приглашения shell и локальной сети; без гостя."""
from types import SimpleNamespace
import unittest

from boot_health_smoke import READY as HEALTH_READY, ROOT as HEALTH_ROOT, TIMEOUT as HEALTH_TIMEOUT, _finished
from shell_prompt import ROOT_PROMPT_EXPECT, root_prompt_after, starts_root_prompt
from local_net import (
    GATEWAY_IP6, LOCAL_DNS_QUESTION, LocalNet, checksum, local_dns_response,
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
            dns_query(question=b"\x07example\x03com\x00\x00\x1c\x00\x01"),  # AAAA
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
        self.assertIn(bytes([6, 4, 10, 0, 2, 3]), offer[0])  # опция DNS
        request = dhcp(3, bytes([50, 4]) + guest_ip
                       + bytes([54, 4, 10, 0, 2, 2]))
        ack = net.handle_frame(request)
        self.assertEqual(len(ack), 1)
        self.assertIn(bytes([53, 1, 5]), ack[0])  # DHCPACK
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
        self.assertEqual(net.errors, [])
        # Невалидный DNS-запрос: ответа нет, ошибка записана.
        self.assertEqual(net.handle_frame(frame(
            bytes(6), 0x0800,
            udp(guest_ip, bytes([10, 0, 2, 100]), 49152, 53,
                dns_query(query_id=0x9999)))), [])
        self.assertEqual(len(net.errors), 1)

if __name__ == "__main__":
    unittest.main()
