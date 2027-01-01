#ifndef STUB_IOKIT_IOKITLIB_H
#define STUB_IOKIT_IOKITLIB_H
#include <mach/mach.h>
#include <sys/types.h>
typedef mach_port_t io_object_t;
typedef io_object_t io_service_t;
typedef io_object_t io_connect_t;
typedef io_object_t io_iterator_t;
typedef unsigned int IOOptionBits;
#define IO_OBJECT_NULL 0
#define kIOMainPortDefault 0
#define kIOMasterPortDefault 0
io_service_t IOServiceGetMatchingService(mach_port_t, void *);
void *IOServiceMatching(const char *);
kern_return_t IOServiceOpen(io_service_t, mach_port_t, uint32_t, io_connect_t *);
kern_return_t IOServiceClose(io_connect_t);
kern_return_t IOObjectRelease(io_object_t);
kern_return_t IOConnectCallScalarMethod(io_connect_t, uint32_t, const uint64_t *, uint32_t,
                                        uint64_t *, uint32_t *);
kern_return_t IOConnectCallStructMethod(io_connect_t, uint32_t, const void *, size_t,
                                        void *, size_t *);

#endif
