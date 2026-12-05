/* SPDX-License-Identifier: Apache-2.0
 * SPDX-FileCopyrightText: 2026 Nash Spence
 * Installed Linux x86-64 entry into one root-selected cgroup before application startup.
 */
#include "targets.h"

_Static_assert(sizeof(unsigned long) == 8, "x86-64 required");
_Static_assert(sizeof(unsigned int) == 4, "Linux credential ABI required");
_Static_assert(SCOPE_UID > 0 && SCOPE_UID < 0xffffffffUL, "unprivileged UID required");
_Static_assert(SCOPE_GID > 0 && SCOPE_GID < 0xffffffffUL, "unprivileged GID required");

__asm__(".global _start\n"
        ".text\n"
        "_start:\n"
        "mov %rsp, %rdi\n"
        "andq $-16, %rsp\n"
        "call protected_launch\n"
        "ud2\n");

static long kernel(long number, long a, long b, long c, long d, long e, long f)
{
    register long fourth __asm__("r10") = d;
    register long fifth __asm__("r8") = e;
    register long sixth __asm__("r9") = f;
    __asm__ volatile("syscall"
                     : "+a"(number)
                     : "D"(a), "S"(b), "d"(c),
                       "r"(fourth), "r"(fifth), "r"(sixth)
                     : "rcx", "r11", "memory");
    return number;
}

__attribute__((noreturn)) static void refuse(void)
{
    static const char message[] = "Protected scope unavailable\n";
    kernel(1, 2, (long)message, sizeof(message) - 1, 0, 0, 0);
    kernel(60, 126, 0, 0, 0, 0, 0);
    __builtin_unreachable();
}

static long descriptor(const char *text)
{
    unsigned long value = 0;
    if (!*text)
        refuse();
    while (*text) {
        unsigned long digit = (unsigned char)*text - '0';
        if (digit > 9 || value > (2147483647UL - digit) / 10)
            refuse();
        value = value * 10 + digit;
        text++;
    }
    if (value < 3)
        refuse();
    return (long)value;
}

__attribute__((noreturn)) void protected_launch(unsigned long *initial)
{
    unsigned int uids[3] = {0}, gids[3] = {0};
    unsigned long argc = initial[0];
    char **argv = (char **)(initial + 1);
    unsigned long *auxiliary = (unsigned long *)(argv + argc + 1);
    unsigned long filesystem[32] = {0};
    struct { unsigned int version; int pid; } header = {0x20080522, 0};
    struct { unsigned int effective, permitted, inheritable; } capabilities[2] = {{0}};
    char *environment[] = {"LANG=C.UTF-8", "LC_ALL=C.UTF-8", (void *)0};
    char **forwarded;
    long scope, membership, memory;

    if (kernel(118, (long)&uids[0], (long)&uids[1], (long)&uids[2], 0, 0, 0)
        || kernel(120, (long)&gids[0], (long)&gids[1], (long)&gids[2], 0, 0, 0)
        || uids[0] || uids[1] || uids[2] || gids[0] || gids[1] || gids[2])
        refuse();
    while (*auxiliary)
        auxiliary++;
    auxiliary++;
    while (auxiliary[0]) {
        if (auxiliary[0] == 23 && auxiliary[1])
            refuse();
        auxiliary += 2;
    }
    if (argc < 2 || argc > (~0UL / sizeof(char *)) - 4)
        refuse();
    scope = descriptor(argv[1]);
    if (kernel(138, scope, (long)filesystem, 0, 0, 0, 0)
        || filesystem[0] != 0x63677270UL)
        refuse();
    membership = kernel(257, scope, (long)"cgroup.procs", 1 | 0x20000 | 0x80000, 0, 0, 0);
    if (membership < 0 || kernel(1, membership, (long)"0\n", 2, 0, 0, 0) != 2)
        refuse();
    /* No application instruction or fork precedes this kernel membership write.
     * The custodian still owns this direct child if it is killed before joining. */
    if (kernel(3, membership, 0, 0, 0, 0, 0)
        || kernel(436, 3, 0xffffffffUL, 0, 0, 0, 0)
        || kernel(157, 8, 0, 0, 0, 0, 0)
        || kernel(157, 47, 4, 0, 0, 0, 0)
        || kernel(116, 0, 0, 0, 0, 0, 0)
        || kernel(119, SCOPE_GID, SCOPE_GID, SCOPE_GID, 0, 0, 0)
        || kernel(117, SCOPE_UID, SCOPE_UID, SCOPE_UID, 0, 0, 0)
        || kernel(126, (long)&header, (long)capabilities, 0, 0, 0, 0)
        || kernel(157, 38, 1, 0, 0, 0, 0))
        refuse();
    memory = kernel(9, 0, (argc + 4) * sizeof(char *), 3, 0x22, -1, 0);
    if ((unsigned long)memory >= (unsigned long)-4095)
        refuse();
    forwarded = (char **)memory;
    forwarded[0] = OWNER_INTERPRETER;
    forwarded[1] = "-I";
    forwarded[2] = "-S";
    forwarded[3] = "-B";
    forwarded[4] = OWNER_PROGRAM;
    for (unsigned long index = 2; index < argc; index++)
        forwarded[index + 3] = argv[index];
    forwarded[argc + 3] = (void *)0;
    kernel(95, 077, 0, 0, 0, 0, 0);
    kernel(59, (long)OWNER_INTERPRETER, (long)forwarded, (long)environment, 0, 0, 0);
    refuse();
}
