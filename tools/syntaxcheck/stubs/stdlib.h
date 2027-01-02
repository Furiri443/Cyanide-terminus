#ifndef STUB_STDLIB_H
#define STUB_STDLIB_H
#include <stddef.h>
void *malloc(size_t);
void *calloc(size_t, size_t);
void *realloc(void *, size_t);
void free(void *);
void exit(int);
int atoi(const char *);
long strtol(const char *, char **, int);
char *getenv(const char *);
int setenv(const char *, const char *, int);
void abort(void);

#endif
