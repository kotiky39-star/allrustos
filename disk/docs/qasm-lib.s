; qasm-lib.s - библиотечный объект примера WP11.7.2.
; Собирается в qobj-lib.qo, кладётся в архив qobj-lib.qa командой qar;
; линкер qasld подтягивает его по неразрешённому символу print_hello.
; Системные вызовы QAH: int 0x80, номер в rax, аргументы rdi/rsi/rdx.
        .equ SYS_WRITE, 1

        .text
        .globl print_hello
print_hello:
        mov rax, SYS_WRITE
        mov rdi, 1              ; stdout
        mov rsi, [rip + msg_ptr] ; адрес строки из таблицы указателей
        mov rdx, msg_len
        int 0x80
        mov rax, 7              ; код выхода для main
        ret

        .data
msg_ptr: .quad msg              ; ABS64-релокация на локальную метку
msg:    .ascii "qasm hello from two objects\n"
        .equ msg_len, 28
