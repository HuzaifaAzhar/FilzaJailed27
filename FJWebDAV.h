// FJWebDAV.h
//
// Standalone, in-process WebDAV server for FilzaJailed27.
//
// Runs entirely inside the Filza process and serves the filesystem using the
// access the tweak already establishes via its sandbox escape / kexploit. It
// does NOT depend on Filza's disabled root helper and does NOT read Filza's
// "secure settings". It is driven by the tweak itself (see FJWebDAV.m for the
// configuration source and autostart logic), independent of Filza's own
// WebDAV UI toggle.
//
// Configuration precedence (read once at start): a plist at
//   <App Documents>/webdav.plist
// then the standard NSUserDefaults, then built-in defaults. Keys:
//   Enabled       (bool)   default NO  - server starts only when YES
//   Port          (int)    default 8080, clamped to 1024..65535
//   Username      (string) REQUIRED, must be non-empty
//   Password      (string) REQUIRED, must be non-empty
//   Root          (string) default "/" - exposed filesystem root
//   LoopbackOnly  (bool)   default NO  - when YES, bind 127.0.0.1/::1 only
//
// Authentication is mandatory: if Username or Password is empty the server
// refuses to start. There is no "empty username means open" path.

#ifndef FJWEBDAV_H
#define FJWEBDAV_H

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@interface FJWebDAVServer : NSObject

+ (instancetype)shared;

// Reads configuration and starts the listener. Returns NO and fills *error on
// failure (already running, missing credentials, bind failure, ...). Safe to
// call from any thread.
- (BOOL)startWithError:(NSError * _Nullable * _Nullable)error;

// Stops the listener and closes the accept socket. Idempotent.
- (void)stop;

- (BOOL)isRunning;

// The port actually bound, or 0 when not running.
- (NSInteger)port;

// A hint URL (http://<host>:<port>/) for display, or nil when not running.
- (nullable NSString *)displayURL;

@end

// Convenience C entry points, callable from Tweak.m without importing the class.
#ifdef __cplusplus
extern "C" {
#endif

// Reads configuration; starts the server only if Enabled==YES and credentials
// are present. Never throws; logs via NSLog. Call once after hooks install.
void FJWebDAVMaybeAutostart(void);

// Start/stop/status shims for a future UI or notification trigger.
BOOL FJWebDAVStart(void);
void FJWebDAVStop(void);
BOOL FJWebDAVIsRunning(void);

#ifdef __cplusplus
}
#endif

NS_ASSUME_NONNULL_END

#endif /* FJWEBDAV_H */
