// qcc-wc.qc - wc-like utility in the qcc language (WP11.7.3).
// qcc is a small C-like language without a preprocessor; it is not C.
// Build and run inside QAH:
//   qcc /docs/qcc-wc.qc -o /qcc-wc.s
//   qasm /qcc-wc.s -o /qcc-wc.elf
//   /qcc-wc.elf /docs/notes.txt
// Prints: lines words bytes path

u8 buf[4096];

i64 is_space(u8 c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

i64 main(i64 argc, u8** argv) {
    if (argc < 2) {
        eprint_str("usage: wc <file>\n");
        return 2;
    }
    i64 fd = open_read(argv[1]);
    if (fd < 0) {
        eprint_str("wc: cannot open ");
        eprint_str(argv[1]);
        eprint_str("\n");
        return 1;
    }
    i64 lines = 0;
    i64 words = 0;
    i64 bytes = 0;
    i64 in_word = 0;
    while (1) {
        i64 n = read_fd(fd, buf, 4096);
        if (n < 0) {
            eprint_str("wc: read error\n");
            close_fd(fd);
            return 1;
        }
        if (n == 0) {
            break;
        }
        bytes += n;
        for (i64 i = 0; i < n; i++) {
            u8 c = buf[i];
            if (c == '\n') {
                lines++;
            }
            if (is_space(c)) {
                in_word = 0;
            } else if (!in_word) {
                in_word = 1;
                words++;
            }
        }
    }
    close_fd(fd);
    print_i64(lines);
    print_str(" ");
    print_i64(words);
    print_str(" ");
    print_i64(bytes);
    print_str(" ");
    print_str(argv[1]);
    print_str("\n");
    return 0;
}
