// Terminus offset-override slots, for hosts that do not build the milestone.
//
// `terminus/sources/krw/rc_layout.m` consults seven runtime overrides before it
// falls back to a build table:
//
//     if (TerminusResolvedAllproc) offsets.allproc = TerminusResolvedAllproc;
//
// Cyanide defines all seven in `terminus/sources/krw/duo_milestone.m`, which is
// the milestone that probes a build the table does not describe. That file is
// 13,000 lines of RemoteCall machinery and it reaches the app-side helper
// (`terminus_backend_helper_duo_*`) and the task-ROP layer, so a framework that
// needs only the *slots* cannot carry it: the link pulls in half the app.
//
// Dopamine's Terminus framework is such a host. It compiles rc_layout.m and the
// rest of `terminus/sources`, so it needs the seven symbols to exist, and it has
// no milestone to fill them. This is that: the slots alone, zero, which is the
// documented "no override" value - the build table wins.
//
// Kept in a sibling directory rather than under `Cyanide/` on purpose:
// Cyanide.xcodeproj compiles its `Cyanide` folder through a
// PBXFileSystemSynchronizedRootGroup, so anything inside it is compiled by both
// targets and `duo_milestone.m` would then define these symbols twice.

#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/sysctl.h>

uint64_t TerminusResolvedAllproc;
uint64_t TerminusResolvedPidHashDescriptor;
uint64_t TerminusResolvedPlatformTaskPolicy;
uint32_t TerminusResolvedProcTaskOffset;
uint32_t TerminusResolvedThreadTROOffset;
uint32_t TerminusResolvedThreadROTaskOffset;
uint32_t TerminusResolvedTaskSharedSlideOffset;

/* `rc_layout.m` asks one question of the hardware and asks the app for the
 * answer:
 *
 *     extern bool gKernelUsesMTE;
 *     static BOOL RCKernelUsesMTE(void) { return gKernelUsesMTE; }
 *
 * Cyanide answers it from `Cyanide/kexploit/offsets.m`, which is part of the app
 * target and stays there. The framework has to answer it itself, so this is the
 * same predicate, copied rather than shared because sharing it would pull the
 * exploit's offsets module into a framework.
 *
 * Weak on purpose: Cyanide compiles this file only through Dopamine, and
 * Dopamine has no other definition - but if the app that links the framework
 * ever gains one, the strong definition should win rather than collide.
 */
__attribute__((weak)) bool gKernelUsesMTE = false;

__attribute__((constructor))
static void term_glue_kernel_mte_flag_init(void)
{
    char machine[64] = {0};
    size_t sz = sizeof(machine);
    if (sysctlbyname("hw.machine", machine, &sz, NULL, 0) != 0) {
        return;
    }
    if (strncmp(machine, "iPhone", 6) == 0) {
        gKernelUsesMTE = atoi(machine + 6) >= 18;
        return;
    }
    if (strncmp(machine, "iPad", 4) == 0) {
        if (atoi(machine + 4) >= 17) {
            gKernelUsesMTE = true;
            return;
        }
        // The M2 iPad Pro models are 42-bit and tag heap pointers, unlike the
        // M1 iPad Air.
        gKernelUsesMTE = strcmp(machine, "iPad14,3") == 0 ||
                         strcmp(machine, "iPad14,4") == 0 ||
                         strcmp(machine, "iPad14,5") == 0 ||
                         strcmp(machine, "iPad14,6") == 0;
    }
}
