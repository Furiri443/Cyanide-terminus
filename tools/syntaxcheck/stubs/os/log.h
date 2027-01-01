#ifndef STUB_OS_LOG_H
#define STUB_OS_LOG_H

// The unified log, as far as the module uses it: one subsystem handle and the
// `os_log_with_type` entry point.
//
// On the real SDK `os_log_with_type` is a macro that wraps `_os_log_impl` in an
// enabled check. That expansion is not reproducible here — it uses statement
// expressions and buffer plumbing a stub has no reason to model — so the stub
// declares a plain variadic function with the same name and signature. The
// syntax check then sees the call site, its format string and its argument
// types, which is the part that can be wrong.

#include <stdint.h>

typedef struct os_log_s *os_log_t;

typedef enum {
	OS_LOG_TYPE_DEFAULT = 0x00,
	OS_LOG_TYPE_INFO = 0x01,
	OS_LOG_TYPE_DEBUG = 0x02,
	OS_LOG_TYPE_ERROR = 0x10,
	OS_LOG_TYPE_FAULT = 0x11,
} os_log_type_t;

os_log_t os_log_create(const char *subsystem, const char *category);
int os_log_type_enabled(os_log_t log, os_log_type_t type);

// The real declaration ends in `, ...)` for the printf-style arguments; the
// check only needs the fixed prefix to type the log handle and the type.
void os_log_with_type(os_log_t log, os_log_type_t type, const char *format, ...)
	__attribute__((format(printf, 3, 4)));

#endif
