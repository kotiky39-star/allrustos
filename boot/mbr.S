/* MBR-загрузчик QAH (15.5 строка 1): грузит stage2 (legacy-stub) с LBA 1
   по физическому адресу 0x10000 через int 13h AH=42h и прыгает в него
   (0x1000:0x0000, DL = загрузочный диск). Число секторов stage2 патчит
   tools/mklegacy.py по магии "QAHSTG2!" ниже; таблицу разделов и подпись
   0x55AA пишет он же. Код обязан влезать в 446 байт до таблицы разделов.
   Ошибка — понятная строка в COM1 и на экран, остановка. */
    .intel_syntax noprefix
    .code16
    .globl _start
_start:
    cli
    xor ax, ax
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov sp, 0x7C00
    mov byte ptr [drive], dl
    cld
    sti
    /* COM1 115200 8N1 */
    mov dx, 0x3FB
    mov al, 0x80
    out dx, al
    mov dx, 0x3F8
    mov al, 1
    out dx, al
    mov dx, 0x3FB
    mov al, 3
    out dx, al
    lea si, [msg_banner]
    call puts
    /* int13 extensions обязательны (LBA-доступ). */
    mov ah, 0x41
    mov bx, 0x55AA
    mov dl, byte ptr [drive]
    int 0x13
    jc fatal_ext
    cmp bx, 0xAA55
    jne fatal_ext
    test cx, 1
    jz fatal_ext
    /* Загрузка stage2: LBA 1.., куски по 64 сектора в 0x10000+. */
    mov dword ptr [cur_lba], 1
    mov word ptr [cur_seg], 0x1000
    mov ax, word ptr [stage2_sectors]
    mov word ptr [left], ax
load_loop:
    cmp word ptr [left], 0
    je load_done
    mov cx, word ptr [left]
    cmp cx, 64
    jbe load_chunk
    mov cx, 64
load_chunk:
    mov word ptr [chunk], cx
    lea si, [dap]
    mov byte ptr [si], 16
    mov byte ptr [si + 1], 0
    mov word ptr [si + 2], cx
    mov word ptr [si + 4], 0
    mov ax, word ptr [cur_seg]
    mov word ptr [si + 6], ax
    mov eax, dword ptr [cur_lba]
    mov dword ptr [si + 8], eax
    mov dword ptr [si + 12], 0
    mov ah, 0x42
    mov dl, byte ptr [drive]
    int 0x13
    jc fatal_disk
    movzx eax, word ptr [chunk]
    add dword ptr [cur_lba], eax
    shl eax, 5
    add word ptr [cur_seg], ax
    mov ax, word ptr [chunk]
    sub word ptr [left], ax
    jmp load_loop
load_done:
    mov dl, byte ptr [drive]
    .byte 0xEA
    .word 0x0000
    .word 0x1000
fatal_ext:
    lea si, [msg_no_ext]
    jmp fatal
fatal_disk:
    lea si, [msg_disk]
fatal:
    push si
    lea si, [msg_fatal]
    call puts
    pop si
    call puts
    lea si, [msg_halted]
    call puts
    cli
1:  hlt
    jmp 1b
puts:
    push ax
    push bx
    push si
2:  mov al, byte ptr [si]
    test al, al
    jz 3f
    call putc
    inc si
    jmp 2b
3:  pop si
    pop bx
    pop ax
    ret
putc:
    push ax
    push bx
    push dx
    mov bl, al
4:  mov dx, 0x3FD
    in al, dx
    test al, 0x20
    jz 4b
    mov dx, 0x3F8
    mov al, bl
    out dx, al
    mov al, bl
    mov ah, 0x0E
    mov bx, 0x0007
    int 0x10
    pop dx
    pop bx
    pop ax
    ret
msg_banner: .asciz "QAH MBR\r\n"
msg_fatal: .asciz "FATAL: "
msg_halted: .asciz "\r\nHalted.\r\n"
msg_no_ext: .asciz "no int13 LBA extensions"
msg_disk: .asciz "stage2 disk read failed"
    /* Магия + число секторов stage2: патчит tools/mklegacy.py. */
    .ascii "QAHSTG2!"
stage2_sectors: .word 0
drive: .byte 0
    .align 2
cur_lba: .long 0
cur_seg: .word 0
left: .word 0
chunk: .word 0
dap: .skip 16
