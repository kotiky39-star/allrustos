# WP12.4 independent heap self-test diagnostic candidate
Inputs are the exact failed SMP4 build manifest, 198 paths; not local main.
The one-file patch applies only to heap.rs, SHA receipt PATCH.sha256.
GUEST-COMPARE.log records the historical guests. The failing guest
recorded just `memory leak in self-test` and not sample counts or owner.
An unrelated allocation is sufficient to explain it, but the data does
not prove this was the historical cause. Do not waive that failure.

The test allocates only six small blocks and grows one to 5,000 bytes.
Sample, operations and comparing the post-cleanup sample now take the same
short HEAP critical section. The same list allocation, growth, coalescing
and in-place resize paths are used. Ordinary GlobalAlloc realloc is
unchanged; test-only fallback copies the common block prefix and updates
the cleanup record. Failed tests no longer retain their own live blocks.
No retries, no timing threshold or weakening of the leak invariant.
Old global numbers are not used to demonstrate no kernel leaks outside
this scope. Independent dark-visual failures are unrelated and not addressed.

HOST.log tests actual production Rust with a bounded host memory arena and
inert paging/lock stand-ins. MUTATION.log must fail for a forgotten block.
KERNEL.log and SAFETY.log record the offline build and checker. No guest
was launched for this patch. Apply it alongside the separately reviewed
WP12.4 renderer candidate and re-run stock SMP2/SMP4; preserve serial/raw
evidence. The stock ktest pass string and guard are unchanged. Repeating
`ktest all` then `ktest heap` under ordinary QEMU workload can corroborate
the fix but would not identify the historical allocations by itself.
