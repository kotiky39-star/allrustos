; qasm-main.s - главный объект примера WP11.7.2 (объекты + линкер).
; Сборка внутри QAH:
;   qasm -c /docs/qasm-main.s -o /qobj-main.qo
;   qasm -c /docs/qasm-lib.s -o /qobj-lib.qo
;   qar -c /qobj-lib.qa /qobj-lib.qo
;   qasld /qobj-main.qo /qobj-lib.qa -o /qobj-hello.elf
;   /qobj-hello.elf        (код выхода 7)
; print_hello определена в qasm-lib.s и подтягивается линкером из архива.
        .equ SYS_EXIT, 0

        .text
        .globl _start
_start:
        call print_hello        ; внешний символ, REL32-релокация
        mov rdi, rax            ; библиотека возвращает код выхода 7
        mov rax, SYS_EXIT
        int 0x80
