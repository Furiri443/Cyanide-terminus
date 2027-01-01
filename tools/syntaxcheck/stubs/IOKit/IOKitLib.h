#ifndef STUB_IOKIT_IOKITLIB_H
#define STUB_IOKIT_IOKITLIB_H
#include <CoreFoundation/CoreFoundation.h>
#include <mach/mach.h>
#include <sys/types.h>
typedef mach_port_t io_object_t;
typedef io_object_t io_service_t;
typedef io_object_t io_connect_t;
typedef io_object_t io_iterator_t;
typedef io_object_t io_registry_entry_t;
typedef unsigned int IOOptionBits;
typedef char io_name_t[128];
typedef char io_string_t[512];
#define IO_OBJECT_NULL 0
#define kIOMainPortDefault 0
#define kIOMasterPortDefault 0
#define kIOServicePlane "IOService"
#define kIODeviceTreePlane "IODeviceTree"
io_service_t IOServiceGetMatchingService(mach_port_t, CFDictionaryRef);
kern_return_t IOServiceGetMatchingServices(mach_port_t, CFDictionaryRef, io_iterator_t *);
CFMutableDictionaryRef IOServiceMatching(const char *);
kern_return_t IOServiceOpen(io_service_t, mach_port_t, uint32_t, io_connect_t *);
kern_return_t IOServiceClose(io_connect_t);
kern_return_t IOObjectRelease(io_object_t);
kern_return_t IOObjectGetClass(io_object_t, io_name_t);
io_object_t IOIteratorNext(io_iterator_t);
io_registry_entry_t IORegistryEntryFromPath(mach_port_t, const io_string_t);
kern_return_t IORegistryEntryGetName(io_registry_entry_t, io_name_t);
kern_return_t IORegistryEntryGetChildIterator(io_registry_entry_t, const io_name_t,
                                              io_iterator_t *);
kern_return_t IORegistryEntryGetParentEntry(io_registry_entry_t, const io_name_t,
                                            io_registry_entry_t *);
CFTypeRef IORegistryEntryCreateCFProperty(io_registry_entry_t, CFStringRef, CFAllocatorRef,
                                          IOOptionBits);
kern_return_t IOConnectCallScalarMethod(io_connect_t, uint32_t, const uint64_t *, uint32_t,
                                        uint64_t *, uint32_t *);
kern_return_t IOConnectCallStructMethod(io_connect_t, uint32_t, const void *, size_t,
                                        void *, size_t *);

#endif
