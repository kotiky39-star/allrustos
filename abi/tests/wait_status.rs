//! WP11.3.2: POSIX-кодировка статуса waitpid и флаги опций.
use abi::sys::wait::*;

#[test]
fn exited_status_round_trips() {
    for code in [0, 1, 7, 42, 101, 130, 137, 255] {
        let status = encode_exited(code);
        assert!(wifexited(status), "code {code}");
        assert_eq!(wexitstatus(status), code);
        assert!(!wifstopped(status));
        assert!(!wifcontinued(status));
    }
    // Код шире байта усекается, как в POSIX.
    assert_eq!(wexitstatus(encode_exited(0x1_07)), 7);
}

#[test]
fn stopped_status_carries_signal() {
    for sig in [19u32, 20] {
        let status = encode_stopped(sig);
        assert!(wifstopped(status), "sig {sig}");
        assert_eq!(wstopsig(status), sig);
        assert!(!wifexited(status));
        assert!(!wifcontinued(status));
    }
}

#[test]
fn continued_status_is_distinct() {
    let status = encode_continued();
    assert!(wifcontinued(status));
    assert!(!wifexited(status));
    assert!(!wifstopped(status));
}

#[test]
fn option_flags_match_linux_and_known_mask() {
    assert_eq!((WNOHANG, WUNTRACED, WCONTINUED), (1, 2, 8));
    assert_eq!(KNOWN, WNOHANG | WUNTRACED | WCONTINUED);
    assert_eq!(KNOWN & !KNOWN, 0);
}
