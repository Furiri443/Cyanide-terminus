#ifndef STUB_UNISTD_H
#define STUB_UNISTD_H
#include <stddef.h>
#include <sys/types.h>
typedef unsigned int useconds_t;
#ifndef SEEK_SET
#define SEEK_SET 0
#define SEEK_CUR 1
#define SEEK_END 2
#endif
int usleep(useconds_t);
int pipe(int[2]);
off_t lseek(int, off_t, int);
int ftruncate(int, off_t);
ssize_t read(int, void *, size_t);
ssize_t write(int, const void *, size_t);
int fsync(int);
void sync(void);
int close(int);
pid_t getpid(void);
pid_t fork(void);

#endif
