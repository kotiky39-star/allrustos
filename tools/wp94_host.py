#!/usr/bin/env python3
"""Host-only WP9.4 acceptance harness. Runs each native case in a fresh process."""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parent.parent

def run(argv, **kwargs):
    try:
        return subprocess.run(argv, cwd=root, check=True, text=True, timeout=30, **kwargs)
    except subprocess.CalledProcessError as error:
        if error.stdout:
            print(error.stdout, end="")
        if error.stderr:
            print(error.stderr, end="")
        raise

with tempfile.TemporaryDirectory(prefix="wp94-host-") as work:
    lib = Path(work) / "libabi.rlib"
    exe = Path(work) / "wp94-host"
    run(["rustc", "--edition=2024", "-D", "warnings", "--crate-name", "abi",
         "--crate-type=rlib", "abi/src/lib.rs", "-o", lib])
    for name, cfg in (("default", []), ("module-heap", ["--cfg", 'feature="wp94-module-heap"'])):
        run(["rustc", "--edition=2024", "--test", "-D", "warnings", *cfg,
             "--extern", f"abi={lib}", "tools/wp94_linked_host.rs", "-o", exe])
        manifest = run([exe, "--list"], capture_output=True).stdout
        cases = [line.removesuffix(": test") for line in manifest.splitlines() if line.endswith(": test")]
        expected = 2 if not cfg else 8
        if not (len(cases) == expected and len(set(cases)) == expected):
            raise RuntimeError(f"{name}: expected {expected} unique test cases, got {manifest}")
        for case in cases:
            result = run([exe, "--exact", case, "--test-threads=1"], capture_output=True).stdout
            if "1 passed; 0 failed; 0 ignored" not in result:
                raise RuntimeError(result)
            print(f"{name}: PASS {case}", flush=True)
    # Compile a second test on the unchanged heap methods in a private host
    # arena, without making the kernel heap the test process global allocator.
    tmp = Path(work)
    (tmp / "memory").mkdir()
    suite = tmp / "wp94_free_list_host.rs"
    suite.write_bytes((root / "tools/wp94_free_list_host.rs").read_bytes())
    original = (root / "kernel/src/memory/heap.rs").read_text()
    marker = "#[global_allocator]\n"
    if original.count(marker) != 1:
        raise RuntimeError("expected exactly one kernel global allocator registration")
    (tmp / "memory/production_heap.rs").write_text(
        original.replace(marker, "", 1) + "\n" + (root / "tools/wp94_free_list_cases.rs").read_text())
    run(["rustc", "--edition=2024", "--test", "-D", "warnings", "--cfg",
         'feature="wp94-module-heap"', suite, "-o", exe])
    result = run([exe, "--test-threads=1"], capture_output=True).stdout
    if "3 passed; 0 failed; 0 ignored" not in result:
        raise RuntimeError(result)
    print(result, end="")
print("WP9.4: 10/10 LKM lifecycle cases and 3/3 real heap cases (host only).")
