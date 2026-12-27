// native-hello.qc - example for native-build (WP16.9.1).
// Build, run and pack inside QAH:
//   native-build build /docs/native-hello.qc /docs/native-lib.s \
//       -o /bin/native-hello.elf --run
// Chain: qcc -> qasm -c -> qasld. The .s next to it is linked as a
// second object; qcc cannot call its functions (a declared but not
// defined function is a compile error), it only proves multi-input
// linking. Unsigned candidate only: nothing is installed.

i64 main(i64 argc, u8** argv) {
    print_str("native: hello from qcc\n");
    return 0;
}
