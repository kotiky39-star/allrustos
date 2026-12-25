"""Host-only checks of the native WP11.6 smoke oracle. Never starts QEMU."""
import unittest
from wp116_gui_smoke import check_reap, geometry, icon_index, launched, ps_table, session_identity


class SmokeOracle(unittest.TestCase):
    def test_dynamic_init_and_shell_identities(self):
        for kernel_first in (True, False):
            a = "[ OK ] WP11.6 GUI init registered pid 89\n"
            b = "wp116-init: ready pid=89 ppid=33\n"
            self.assertEqual(session_identity(a + b if kernel_first else b + a), (89, 33))

    def test_init_with_wrong_pid_is_not_accepted(self):
        with self.assertRaises(ValueError):
            session_identity("[ OK ] WP11.6 GUI init registered pid 89\nwp116-init: ready pid=87 ppid=33\n")

    def test_shell_paint_or_wrong_route_is_not_accepted(self):
        with self.assertRaises(ValueError):
            launched("paint: creating window\n", "menu", "/bin/paint.elf")
        with self.assertRaises(ValueError):
            launched('wp116-gui: launched source=icon pid=98 image="/bin/paint.elf"\n', "menu", "/bin/paint.elf")
        self.assertEqual(launched('wp116-gui: launched source=menu pid=98 image="/bin/paint.elf"\n',
                                  "menu", "/bin/paint.elf"), 98)

    def test_wrong_pid_parent_or_exit_status_fails(self):
        for row in ("init=89 pid=100 status=0", "init=90 pid=99 status=0", "init=89 pid=99 status=137"):
            with self.assertRaises(ValueError):
                check_reap(f"wp116-init: reaped {row}\n", 89, 99)
        check_reap("paint: done\nwp116-init: reaped init=89 pid=99 status=0\n", 89, 99)

    def test_ps_preserves_zombie_and_wait_states(self):
        ps = """PID PPID UID GID PGID TYPE STATE CPU% TIME RSS PEAK HOME NAME
89 33 0 0 89 user wait 0 00:00:01 4K 16K 0 init
99 89 0 0 99 user zombie 0 00:00:00 0K 8K 1 paint
cos:/$ 
"""
        self.assertEqual(ps_table(ps), {89: (33, "user", "wait", "init"), 99: (89, "user", "zombie", "paint")})
        with self.assertRaises(ValueError):
            ps_table("cos:/$ ps\n")

    def test_icon_uses_physical_directory_order(self):
        rows = ("d 0 2026-01-02 12:00 EFI          EFI\n"
                "- 44 2026-01-02 12:00 HELLO.TXT    hello.txt\n"
                "d 0 2026-01-02 12:00 DOCS         docs\n")
        self.assertEqual(icon_index(rows), 1)
        with self.assertRaises(ValueError):
            icon_index(rows + rows)

    def test_icon_position_avoids_console_hit_region(self):
        self.assertEqual(geometry("Framebuffer 1024x768 stride ", 3), (
            (40, 728), (40, 557), (519, 111), (242, 36), (274, 50), (579, 121),
        ))
        with self.assertRaises(ValueError):
            geometry("Framebuffer 640x480 stride ", 8)


if __name__ == "__main__":
    unittest.main()
