//! Host tests use the unmodified production shell grammar and environment snapshots.
extern crate alloc;
#[path = "../../kernel/src/environment.rs"]
mod environment;
#[path = "../../kernel/src/shell_syntax.rs"]
mod shell_syntax;

use environment::{Snapshot, updated};
use shell_syntax::{Command, Redirection, parse};

fn with(vars: &[(&str, &str)]) -> Snapshot {
    vars.iter().fold(None, |env, &(key, val)| updated(env, key, Some(val)).unwrap())
}

fn simple(line: &str, env: &Snapshot, expected: &[&str], background: bool) {
    assert_eq!(parse(line, env).unwrap(), Command::Simple {
        argv: expected.iter().map(|&s| s.to_owned()).collect(),
        redirect: None,
        background,
    });
}

#[test]
fn expands_names_from_a_snapshot_and_does_not_split() {
    let old = with(&[("FOO", "two words"), ("_N9", "42")]);
    let new = updated(old.clone(), "FOO", Some("new")).unwrap();
    simple("echo a$FOO:${_N9} '$FOO' \"${FOO}z\"", &old,
           &["echo", "atwo words:42", "$FOO", "two wordsz"], false);
    simple("echo $FOO", &new, &["echo", "new"], false);
    simple("echo $FOO", &old, &["echo", "two words"], false);
}

#[test]
fn expansion_is_not_recursive_or_operator_syntax() {
    let env = with(&[("D", ">"), ("A", "&"), ("P", "|"), ("X", "$A;literal 東京")]);
    simple("echo $D $P $X $A", &env, &["echo", ">", "|", "$A;literal 東京", "&"], false);
    simple("run print \"$A\" &", &env, &["run", "print", "&"], true);
    assert_eq!(parse("getenv X|grep $X", &env).unwrap(), Command::Pipeline(vec![
        vec!["getenv".to_owned(), "X".to_owned()], vec!["grep".to_owned(), "$A;literal 東京".to_owned()],
    ]));
}

#[test]
fn parses_escapes_inside_and_outside_quotes() {
    let env = with(&[("A", "not literal")]);
    simple(r#"echo "\$A" \$A 'a\b$A' "a\b" a\|b \> "\\""#, &env,
           &["echo", "$A", "$A", "a\\b$A", "a\\b", "a|b", ">", "\\"], false);
}

#[test]
fn unset_names_have_no_data_but_keep_their_argv_slot() {
    let env = with(&[("EMPTY", "")]);
    simple("echo $UNSET $EMPTY x${UNSET}y '' $9", &env,
           &["echo", "", "", "xy", "", "$9"], false);
    assert_eq!(parse("$UNSET hi", &env), Err("empty command name"));
}

#[test]
fn operators_are_explicit_and_never_come_from_data() {
    let env = with(&[("PATHNAME", "out name"), ("AMP", "&"), ("O", ">")]);
    assert_eq!(parse("echo $O>>${PATHNAME}", &env).unwrap(), Command::Simple {
        argv: vec!["echo".to_owned(), ">".to_owned()],
        redirect: Some(Redirection { filename: "out name".to_owned(), append: true }),
        background: false,
    });
    simple(r#"echo '&' \& ">" "a|" $AMP"#, &env, &["echo", "&", "&", ">", "a|", "&"], false);
    simple("spin 2&  ", &env, &["spin", "2"], true);
    simple("echo ''&", &env, &["echo", ""], true);
    simple("echo a&b", &env, &["echo", "a&b"], false);
}

#[test]
fn malformed_syntax_fails_before_exec() {
    for line in [
        "echo 'unclosed", "echo \\", "echo ${", "echo ${}", "echo ${1x}",
        "echo hi >", "echo hi > $MISSING", "echo hi > output extra",
        "> out", "echo hi > a > b", "| ls", "ls |", "ls | | grep x",
        "ls > file | grep x", "ls | grep x > file", "ls | grep x&", "ls&|grep x",
    ] {
        assert!(parse(line, &None).is_err(), "{line}");
    }
    assert_eq!(parse(" \t ", &None).unwrap(), Command::Empty);
}

#[test]
fn enforces_environment_and_command_limits() {
    let max = "x".repeat(1024);
    let env = with(&[("X", &max)]);
    assert_eq!(parse("echo $X$X$X$X$X", &env), Err("command expansion too long"));
    assert_eq!(parse(&format!("echo ${{{}}}", "v".repeat(65)), &env), Err("invalid variable name"));
    simple("echo $X", &env, &["echo", &max], false);
}

#[test]
fn distinct_merged_syscall_slots() {
    assert_eq!(abi::sys::SYS_RECV, 57);
    assert_eq!(abi::sys::SYS_ALARM, 58);
    assert_eq!(abi::sys::SYS_GETENV, 59);
    assert_eq!(abi::sys::SYS_CREATE_NEW_FILE, 60);
    assert_eq!(abi::sys::SYS_WAITPID, 61);
    assert_eq!(abi::sys::SYS_SO_NEXT_INIT, 62);
    assert_eq!(abi::sys::SYS_UNLOAD_SO, 63);
    assert_eq!(abi::sys::SYS_SO_NEXT_FINI, 64);
    assert_eq!(abi::sys::SYS_SO_FINISH_UNLOAD, 65);
    assert_eq!(abi::sys::SYS_GETUID, 66);
    assert_eq!(abi::sys::SYS_GETGID, 67);
    assert_eq!(abi::sys::SYS_SETUID, 68);
    assert_eq!(abi::sys::SYS_SETGID, 69);
    assert_eq!(abi::sys::SYS_MEM_INFO, 70);
    assert_eq!(abi::sys::SYSCALL_COUNT, 81);
    assert_eq!(abi::sys::SYS_MKDIR, 79);
    assert_eq!(abi::sys::SYS_GETRANDOM, 80);
    assert_eq!(abi::sys::SYS_SETPGID, 71);
    assert_eq!(abi::sys::SYS_TCSETPGRP, 74);
    assert_eq!(abi::sys::SYS_CPU_AFFINITY, 75);
    assert_eq!(abi::sys::SYS_SO_RESOLVE_PLT, 76);
    assert_eq!(abi::sys::SYS_SO_NEXT_IRELATIVE, 77);
    assert_eq!(abi::sys::SYS_SO_STORE_IRELATIVE, 78);
}

#[test]
fn cpu_affinity_mask_words_roundtrip() {
    // 15.5 строка 16: маска syscall 75 — четыре слова, слоты за 64 и 32
    // не теряются (MCS/affinity не привязаны к 32 CPU).
    let mut mask = abi::cpuset::CpuSet::EMPTY;
    for slot in [0u32, 31, 32, 63, 64, 255] {
        mask.insert(slot).unwrap();
    }
    let words = mask.words();
    assert_eq!(words[0], (1 << 0) | (1u64 << 31) | (1u64 << 32) | (1u64 << 63));
    assert_eq!(words[1], 1);
    assert_eq!(words[3], 1u64 << 63);
    assert_eq!(abi::cpuset::CpuSet::from_words(words), mask);
}
