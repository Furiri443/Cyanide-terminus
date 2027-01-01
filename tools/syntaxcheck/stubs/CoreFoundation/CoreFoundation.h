#ifndef STUB_COREFOUNDATION_COREFOUNDATION_H
#define STUB_COREFOUNDATION_COREFOUNDATION_H

// The slice of CoreFoundation that the SPTM chain sources touch: read a
// device-tree property as a CFTypeRef, ask what it is, and look inside a CFData.
//
// Like the rest of these stubs this is not CoreFoundation - it declares exactly
// what `Dopamine/.../SPTMBypass/gfx_g13.c` sends, so libclang can type-check that
// file with no SDK on the machine. If the source needs another function, this
// header grows with it; nothing is declared speculatively.

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef const void *CFTypeRef;
typedef const void *CFAllocatorRef;
typedef long CFIndex;
typedef unsigned long CFTypeID;

typedef const struct __CFData *CFDataRef;
typedef const struct __CFString *CFStringRef;
typedef const struct __CFDictionary *CFDictionaryRef;
typedef struct __CFDictionary *CFMutableDictionaryRef;

#define kCFAllocatorDefault ((CFAllocatorRef)0)

// A literal, cast: the real CFSTR() builds a constant CFString at load time,
// which a syntax-only check has no use for.
#define CFSTR(cStr) ((CFStringRef)(cStr))

CFTypeID CFGetTypeID(CFTypeRef cf);
CFTypeID CFDataGetTypeID(void);
CFIndex CFDataGetLength(CFDataRef theData);
const uint8_t *CFDataGetBytePtr(CFDataRef theData);
void CFRelease(CFTypeRef cf);

#endif
