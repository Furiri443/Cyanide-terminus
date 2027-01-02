#ifndef STUB_FCNTL_H
#define STUB_FCNTL_H
#include <sys/types.h>

// Only the flags the module actually opens with. The real header's values are
// file-scope constants; the check parses, it does not link, but a missing name
// would be a diagnostic just like a missing prototype.
#define O_RDONLY 0x0000
#define O_WRONLY 0x0001
#define O_RDWR   0x0002
#define O_CREAT  0x0200
#define O_TRUNC  0x0400
#define O_APPEND 0x0008

int open(const char *, int, ...);
int creat(const char *, mode_t);
int fcntl(int, int, ...);

#endif
