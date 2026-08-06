/* kpm-rootstealth.lds — KPM linker script
 * Author: kelexine <https://github.com/kelexine>
 *
 * Purpose:
 *   When building a -fpic relocatable object, GNU ld / lld may synthesise
 *   procedure-linkage-table (.plt) stubs and floating-point register-save
 *   trampolines (.init.plt, .text.ftrace_trampoline).  In kernel space those
 *   stubs reference GLIBC / VDSO symbols that do not exist, which causes
 *   KernelPatch's runtime loader to fail.
 *
 *   Marking these sections NOLOAD forces them to be present in the ELF section
 *   table (satisfying the linker) but allocates zero bytes, so KernelPatch
 *   ignores them.  This matches the linker script shipped with every official
 *   KernelPatch demo (demo-hello/hello.lds).
 *
 * Usage:
 *   ld -r -T kpm-rootstealth.lds kpm-rootstealth.o -o kpm-rootstealth.kpm
 *   — OR —
 *   clang -r -T kpm-rootstealth.lds kpm-rootstealth.o -o kpm-rootstealth.kpm
 */

SECTIONS {
	.plt                   (NOLOAD) : { BYTE(0) }
	.init.plt              (NOLOAD) : { BYTE(0) }
	.text.ftrace_trampoline (NOLOAD) : { BYTE(0) }
}
