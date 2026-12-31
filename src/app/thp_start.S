/* Static x86-64 musl writes __environ in .bss before running constructors. */
#include <asm/unistd.h>

/* linux/prctl.h contains C declarations. */
.equ PR_SET_THP_DISABLE, 41

.text
.globl thp_start
.type thp_start, @function
thp_start:
    /* Use the raw syscall because libc has yet to set up errno. */
    mov $ __NR_prctl, %eax
    mov $ PR_SET_THP_DISABLE, %edi
    mov $1, %esi
    xor %edx, %edx
    xor %r10d, %r10d
    xor %r8d, %r8d
    syscall
    jmp _start
.size thp_start, .-thp_start

.section .note.GNU-stack,"",@progbits
