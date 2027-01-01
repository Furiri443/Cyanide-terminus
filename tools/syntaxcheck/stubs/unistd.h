#ifndef STUB_UNISTD_H
#define STUB_UNISTD_H
#include <stddef.h>
#include <sys/types.h>
typedef unsigned int useconds_t;
int usleep(useconds_t);
int pipe(int[2]);
ssize_t read(int, void *, size_t);
ssize_t write(int, const void *, size_t);
void sync(void);
int close(int);
pid_t getpid(void);
pid_t fork(void);

#endif
