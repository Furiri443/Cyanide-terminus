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

#include <stdint.h>

uint64_t TerminusResolvedAllproc;
uint64_t TerminusResolvedPidHashDescriptor;
uint64_t TerminusResolvedPlatformTaskPolicy;
uint32_t TerminusResolvedProcTaskOffset;
uint32_t TerminusResolvedThreadTROOffset;
uint32_t TerminusResolvedThreadROTaskOffset;
uint32_t TerminusResolvedTaskSharedSlideOffset;
