; qasm-hello.s - пример для ассемблера qasm (WP11.7.1).
; Сборка внутри QAH:  qasm /docs/qasm-hello.s -o /qasm-hello.elf
; Запуск:              /qasm-hello.elf   (код выхода 7)
; Системные вызовы QAH: int 0x80, номер в rax, аргументы rdi/rsi/rdx.
        .equ SYS_EXIT, 0
        .equ SYS_WRITE, 1

        .text
        .globl _start
_start:
        mov rax, SYS_WRITE
        mov rdi, 1              ; stdout
        mov rsi, msg
        mov rdx, msg_len
        int 0x80
        ; сумма 1..7 циклом - проверка cmp/jcc/add внутри гостя
        xor rcx, rcx
        xor rax, rax
loop:
        inc rcx
        add rax, rcx
        cmp rcx, 7
        jne loop                ; rax = 28
        sub rax, 21             ; код выхода 7
        mov rdi, rax
        mov rax, SYS_EXIT
        int 0x80

        .data
msg:    .ascii "qasm hello from ring 3\n"
        .equ msg_len, 23
