#ifndef STUB_PTHREAD_H
#define STUB_PTHREAD_H
#include <stddef.h>
typedef unsigned long pthread_t;
typedef struct { long __opaque[8]; } pthread_mutex_t;
int pthread_create(pthread_t *, const void *, void *(*)(void *), void *);
int pthread_join(pthread_t, void **);
int pthread_mutex_lock(pthread_mutex_t *);
int pthread_mutex_unlock(pthread_mutex_t *);

#endif
