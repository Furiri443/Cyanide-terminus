#ifndef STUB_MACH_MACH_H
#define STUB_MACH_MACH_H
#include <sys/types.h>
typedef unsigned int mach_port_t;
typedef unsigned int mach_port_name_t;
typedef unsigned int mach_msg_type_number_t;
typedef int kern_return_t;
typedef unsigned long mach_vm_address_t;
typedef unsigned long long mach_vm_size_t;
typedef unsigned long vm_address_t;
typedef unsigned long vm_size_t;
typedef unsigned long vm_offset_t;
typedef unsigned int natural_t;
typedef natural_t mach_port_right_t;
typedef struct { mach_port_t name; } mach_port_name_array_t;
#define MACH_PORT_NULL 0
#define MACH_PORT_VALID(name) (((name) != 0) && ((name) != 0xffffffff))
#define KERN_SUCCESS 0
#define KERN_INVALID_ARGUMENT 4
#define KERN_FAILURE 5
#define VM_PROT_READ 1
#define VM_PROT_WRITE 2
#define VM_PROT_EXECUTE 4
mach_port_t mach_task_self(void);
mach_port_t mach_host_self(void);
kern_return_t mach_port_deallocate(mach_port_t, mach_port_t);
kern_return_t mach_vm_allocate(mach_port_t, mach_vm_address_t *, mach_vm_size_t, int);
kern_return_t mach_vm_deallocate(mach_port_t, mach_vm_address_t, mach_vm_size_t);

#endif
