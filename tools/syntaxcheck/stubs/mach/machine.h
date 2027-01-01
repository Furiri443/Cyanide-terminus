#ifndef STUB_MACH_MACHINE_H
#define STUB_MACH_MACHINE_H
typedef int cpu_type_t;
typedef int cpu_subtype_t;
typedef int cpu_threadtype_t;

// The two CPU families the G13 firmware primitive accepts, at their real values
// (mach/machine.h): A13 T8030 and A14 T8101. gfx_g13.c selects its board with
// these, so a wrong value here would hide a real dispatch error.
#define CPUFAMILY_ARM_LIGHTNING_THUNDER 0x462504D2
#define CPUFAMILY_ARM_FIRESTORM_ICESTORM 0x1D13140D

#endif
