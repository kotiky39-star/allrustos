Welcome to COS - a small x86_64 operating system written in Rust from scratch.

Everything here is hand-written: the UEFI loader, the kernel, the drivers
(framebuffer console, PS/2 keyboard, ATA PIO, FAT16/FAT32), the scheduler,
the system calls and the user-space runtime. No external crates are used.

Try these commands:
  help            list all shell commands
  ls /bin         user programs (ELF executables, run in ring 3)
  hello           fork, wait, TLS and file I/O from user mode
  greet           reads a line from the keyboard via sys_read
  spin 5 &        busy loop in the background (preemptive scheduling)
  ps / kill <pid> list processes / terminate one
  fault pf        a page fault in ring 3 kills only the process
  filetest keep   file create/append/seek/read from ring 3
  write note.txt some text      then: cat note.txt
  demo            kernel threads: yield, sleep, preemption
  crash df        kernel stack overflow -> double fault on IST1 (halts)
  meminfo, uptime, date, colors, df, cpuinfo, reboot, shutdown
