#ifndef STUB_XPC_XPC_H
#define STUB_XPC_XPC_H

// libjailbreak's info.h includes <xpc/xpc.h> for the types it quotes in its own
// declarations; nothing in the chain sources calls xpc directly. Only the types
// are declared, so an accidental use fails to compile instead of silently
// passing against a richer stub.

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>  // libjailbreak's info.h uses strdup without including it

typedef void *xpc_object_t;
typedef void *xpc_type_t;
typedef void *xpc_connection_t;
typedef const void *xpc_handler_t;

#define XPC_TYPE_ERROR (&_xpc_type_error)
#define XPC_TYPE_DICTIONARY (&_xpc_type_dictionary)
#define XPC_TYPE_ARRAY (&_xpc_type_array)
#define XPC_TYPE_STRING (&_xpc_type_string)
#define XPC_TYPE_BOOL (&_xpc_type_bool)
#define XPC_TYPE_UINT64 (&_xpc_type_uint64)
#define XPC_TYPE_INT64 (&_xpc_type_int64)
#define XPC_TYPE_DATA (&_xpc_type_data)

extern const struct _xpc_type_s _xpc_type_error;
extern const struct _xpc_type_s _xpc_type_dictionary;
extern const struct _xpc_type_s _xpc_type_array;
extern const struct _xpc_type_s _xpc_type_string;
extern const struct _xpc_type_s _xpc_type_bool;
extern const struct _xpc_type_s _xpc_type_uint64;
extern const struct _xpc_type_s _xpc_type_int64;
extern const struct _xpc_type_s _xpc_type_data;

// libjailbreak's info.h inlines its own settings loader, which reads and writes
// two strings through xpc.
const char *xpc_dictionary_get_string(xpc_object_t xdict, const char *key);
void xpc_dictionary_set_string(xpc_object_t xdict, const char *key, const char *value);

#endif
