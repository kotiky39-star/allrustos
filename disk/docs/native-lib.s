; native-lib.s - second object for the native-build example (WP16.9.1).
; Linked next to native-hello.qc by qasld; qcc cannot call it (see
; the .qc comment), it proves multi-input native linking.
        .text
        .globl nb_answer
nb_answer:
        mov rax, 42
        ret
