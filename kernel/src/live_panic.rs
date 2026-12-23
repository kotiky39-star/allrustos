use core::panic::PanicInfo;

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    crate::serial::crash_notice(b"Live RAM stage: panic; stopped without persistent dump");
    crate::arch::cpu::halt_forever()
}
