#ifndef STUB_STDARG_H
#define STUB_STDARG_H

// `__builtin_va_list` and the four macros below are compiler builtins; clang
// supplies them without any header. This file exists so `-nostdinc` has an
// `stdarg.h` to resolve, for the sources that log through a va_list.
typedef __builtin_va_list va_list;

#define va_start(ap, last) __builtin_va_start(ap, last)
#define va_end(ap)         __builtin_va_end(ap)
#define va_arg(ap, type)   __builtin_va_arg(ap, type)
#define va_copy(dest, src) __builtin_va_copy(dest, src)

#endif
