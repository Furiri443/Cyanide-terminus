#ifndef STUB_FOUNDATION_FOUNDATION_H
#define STUB_FOUNDATION_FOUNDATION_H

// A Foundation narrow enough to parse the chain sources with -nostdinc.
//
// This is not a Foundation: it declares exactly the classes and messages that
// Cyanide/kexploit/terminus_chain_backend.m sends, so libclang can type-check
// that file on a machine with no SDK.  Every declaration is load-bearing -- a
// missing method turns a typo into a diagnostic in the wrong place, and a wrong
// signature would let a real bug through -- so keep it in step with the sources
// rather than growing it speculatively.
//
// Only -fsyntax-only uses this.  The macOS CI job compiles the same file against
// the iOS SDK, which is the authoritative check.

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

typedef signed char BOOL;
#ifndef YES
#define YES ((BOOL)1)
#define NO ((BOOL)0)
#endif
#ifndef nil
// What NSObjCRuntime.h uses in C: a null pointer constant, so passing it to an
// out-parameter such as `NSError **` stays clean.
#define nil ((void *)0)
#endif

typedef unsigned long NSUInteger;
typedef long NSInteger;
typedef double NSTimeInterval;
typedef NSUInteger NSStringEncoding;
typedef NSUInteger NSSearchPathDirectory;
typedef NSUInteger NSSearchPathDomainMask;
typedef NSUInteger NSURLResourceKey;

#define NS_ASSUME_NONNULL_BEGIN _Pragma("clang assume_nonnull begin")
#define NS_ASSUME_NONNULL_END _Pragma("clang assume_nonnull end")
#define FOUNDATION_EXPORT extern
#define NS_ENUM(_type, _name) enum _name : _type _name; enum _name : _type
#define NS_OPTIONS(_type, _name) enum _name : _type _name; enum _name : _type
#define NS_SWIFT_NAME(_name)
#define API_AVAILABLE(...)
#define API_DEPRECATED(...)

enum {
    NSUserDomainMask = 1,
    NSCachesDirectory = 13,
};

@class NSString;
@class NSArray;
@class NSDictionary;
@class NSNumber;
@class NSURL;
@class NSError;
@class NSBundle;
@class NSFileManager;

@protocol NSObject
- (BOOL)isEqual:(id)object;
- (BOOL)respondsToSelector:(SEL)selector;
- (Class)class;
@end

@protocol NSCopying
@end

typedef struct {
    unsigned long state;
    id *itemsPtr;
    unsigned long *mutationsPtr;
    unsigned long extra[5];
} NSFastEnumerationState;

@protocol NSFastEnumeration
- (NSUInteger)countByEnumeratingWithState:(NSFastEnumerationState *)state
                                  objects:(id *)buffer
                                    count:(NSUInteger)length;
@end

__attribute__((objc_root_class))
@interface NSObject <NSObject>
+ (instancetype)alloc;
+ (Class)class;
+ (instancetype)new;
- (instancetype)init;
- (NSString *)description;
@end

@interface NSString : NSObject <NSCopying>
+ (instancetype)string;
+ (instancetype)stringWithUTF8String:(const char *)bytes;
+ (instancetype)stringWithFormat:(NSString *)format, ...;
@property (readonly) NSUInteger length;
@property (readonly) const char *UTF8String;
@property (readonly) NSString *lowercaseString;
@property (readonly) NSString *lastPathComponent;
- (NSString *)stringByAppendingPathExtension:(NSString *)extension;
- (NSString *)stringByAppendingPathComponent:(NSString *)component;
- (BOOL)hasPrefix:(NSString *)prefix;
- (BOOL)containsString:(NSString *)needle;
- (BOOL)isEqualToString:(NSString *)other;
@end

@interface NSArray<__covariant ObjectType> : NSObject <NSFastEnumeration>
+ (instancetype)array;
+ (instancetype)arrayWithObjects:(const ObjectType [])objects count:(NSUInteger)count;
@property (readonly) NSUInteger count;
@property (readonly) ObjectType firstObject;
- (ObjectType)objectAtIndexedSubscript:(NSUInteger)index;
@end

@interface NSDictionary<__covariant KeyType, __covariant ObjectType> : NSObject
+ (instancetype)dictionary;
+ (instancetype)dictionaryWithObjects:(const ObjectType [])objects
                             forKeys:(const KeyType [])keys
                               count:(NSUInteger)count;
- (ObjectType)objectForKeyedSubscript:(KeyType)key;
@end

@interface NSNumber : NSObject
@property (readonly) unsigned long long unsignedLongLongValue;
@property (readonly) long long longLongValue;
@property (readonly) BOOL boolValue;
+ (NSNumber *)numberWithUnsignedLongLong:(unsigned long long)value;
@end

@interface NSError : NSObject
@property (readonly) NSInteger code;
@property (readonly) NSString *domain;
@property (readonly) NSString *localizedDescription;
@end

@interface NSURL : NSObject
+ (instancetype)fileURLWithPath:(NSString *)path;
@property (readonly, copy) NSString *path;
@property (readonly, copy) NSString *lastPathComponent;
- (NSURL *)URLByAppendingPathComponent:(NSString *)component;
- (NSURL *)URLByAppendingPathComponent:(NSString *)component isDirectory:(BOOL)isDirectory;
- (BOOL)getResourceValue:(out id *)value forKey:(NSURLResourceKey)key error:(out NSError **)error;
- (BOOL)setResourceValue:(id)value forKey:(NSURLResourceKey)key error:(out NSError **)error;
@end

extern NSURLResourceKey const NSURLFileSizeKey;
extern NSURLResourceKey const NSURLIsExcludedFromBackupKey;

@interface NSBundle : NSObject
+ (NSBundle *)mainBundle;
+ (NSBundle *)bundleForClass:(Class)aClass;
+ (NSBundle *)bundleWithPath:(NSString *)path;
@property (readonly, copy) NSString *bundlePath;
@property (readonly, copy) NSString *executablePath;
- (NSString *)pathForResource:(NSString *)name ofType:(NSString *)extension;
- (NSURL *)URLForResource:(NSString *)name withExtension:(NSString *)extension;
@end

@interface NSFileManager : NSObject
+ (NSFileManager *)defaultManager;
- (NSArray<NSURL *> *)URLsForDirectory:(NSSearchPathDirectory)directory
                             inDomains:(NSSearchPathDomainMask)domainMask;
- (BOOL)createDirectoryAtURL:(NSURL *)url
 withIntermediateDirectories:(BOOL)createIntermediates
                  attributes:(NSDictionary *)attributes
                       error:(out NSError **)error;
- (BOOL)removeItemAtURL:(NSURL *)url error:(out NSError **)error;
// Foundation's four copy/move pairs, named the way Foundation names them. This
// stub declared -copyItemAtPath:toURL:error: for a while, which is not a method
// in any SDK -- and because the stub declared it, `check.py` stayed green while
// xcodebuild failed on the same line. A stub that invents API is worse than no
// stub: it is a check that cannot fail.
- (BOOL)copyItemAtPath:(NSString *)source toPath:(NSString *)destination
                 error:(out NSError **)error;
- (BOOL)copyItemAtURL:(NSURL *)source toURL:(NSURL *)destination error:(out NSError **)error;
- (BOOL)moveItemAtPath:(NSString *)source toPath:(NSString *)destination
                 error:(out NSError **)error;
- (BOOL)moveItemAtURL:(NSURL *)source toURL:(NSURL *)destination error:(out NSError **)error;
- (BOOL)fileExistsAtPath:(NSString *)path;
@end

@interface NSRecursiveLock : NSObject
- (void)lock;
- (void)unlock;
@end

@interface NSLock : NSObject
- (void)lock;
- (void)unlock;
@end

#endif /* STUB_FOUNDATION_FOUNDATION_H */
