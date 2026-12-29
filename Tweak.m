@import UIKit;
#import <objc/runtime.h>
#import <objc/message.h>
#import <xpc/xpc.h>

#include "kexploit/kexploit_opa334.h"
#include "kexploit/kutils.h"
#include "sandbox_escape.h"
#include "apfs_own.h"
#include "terminus_bridge.h"
#import "FJWebDAV.h"
#include <sys/mount.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <dirent.h>
#include <utime.h>
#include <stdarg.h>
#include <sys/param.h>
#include <pthread.h>
#include <mach/mach.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>

#pragma mark - Root Helper Hooks

static BOOL hook_isRootHelperAvailable(id self, SEL _cmd) {
    return NO;
}

static int hook_spawnRootHelper(id self, SEL _cmd) { return 0; }
static int hook_spawnRootHelperIfNeeds(id self, SEL _cmd) { return 0; }
static int hook_respawnRootHelper(id self, SEL _cmd) { return 0; }
static void hook_tryLoadFilzaHelper(id self, SEL _cmd) {}
static void hook_createHelperConnectionIfNeeds(id self, SEL _cmd) {}

static int hook_spawnRoot_args_pid(id self, SEL _cmd, id path, id args, int *pid) {
    if (pid) *pid = 0;
    return -1;
}

static id hook_sendObjectWithReplySync(id self, SEL _cmd, id msg) {
    return (id)xpc_null_create();
}

static id hook_sendObjectWithReplySync_fd(id self, SEL _cmd, id msg, int *fd) {
    if (fd) *fd = -1;
    return (id)xpc_null_create();
}

static id hook_sendObjectWithReplySync_fd_logintty(id self, SEL _cmd, id msg, int *fd, BOOL logintty) {
    if (fd) *fd = -1;
    return (id)xpc_null_create();
}

static void hook_sendObjectNoReply(id self, SEL _cmd, id msg) {}

static void hook_sendObjectWithReplyAsync(id self, SEL _cmd, id msg, id queue, id completion) {
    if (completion) { void (^block)(id) = completion; block(nil); }
}

#pragma mark - Zip/Unzip via minizip C API (linked in Filza binary)

// minizip C functions — statically linked in Filza, resolve via dlsym at runtime
#include <dlfcn.h>
typedef void* zipFile64;
typedef void* unzFile64;

// Function pointer types
static zipFile64 (*p_zipOpen64)(const char*, int);
static int (*p_zipOpenNewFileInZip64)(zipFile64, const char*, const void*, const void*, unsigned, const void*, unsigned, const char*, int, int, int);
static int (*p_zipWriteInFileInZip)(zipFile64, const void*, unsigned);
static int (*p_zipCloseFileInZip)(zipFile64);
static int (*p_zipClose)(zipFile64, const char*);
static unzFile64 (*p_unzOpen64)(const char*);
static int (*p_unzGoToFirstFile)(unzFile64);
static int (*p_unzGoToNextFile)(unzFile64);
static int (*p_unzGetCurrentFileInfo64)(unzFile64, void*, char*, unsigned long, void*, unsigned long, char*, unsigned long);
static int (*p_unzOpenCurrentFilePassword)(unzFile64, const char*);
static int (*p_unzReadCurrentFile)(unzFile64, void*, unsigned);
static int (*p_unzCloseCurrentFile)(unzFile64);
static int (*p_unzClose)(unzFile64);

static bool g_minizipLoaded = false;
static void loadMinizip(void) {
    if (g_minizipLoaded) return;
    // RTLD_DEFAULT searches all loaded images including Filza's statically linked minizip
    p_zipOpen64 = dlsym(RTLD_DEFAULT, "zipOpen64");
    p_zipOpenNewFileInZip64 = dlsym(RTLD_DEFAULT, "zipOpenNewFileInZip64");
    p_zipWriteInFileInZip = dlsym(RTLD_DEFAULT, "zipWriteInFileInZip");
    p_zipCloseFileInZip = dlsym(RTLD_DEFAULT, "zipCloseFileInZip");
    p_zipClose = dlsym(RTLD_DEFAULT, "zipClose");
    p_unzOpen64 = dlsym(RTLD_DEFAULT, "unzOpen64");
    p_unzGoToFirstFile = dlsym(RTLD_DEFAULT, "unzGoToFirstFile");
    p_unzGoToNextFile = dlsym(RTLD_DEFAULT, "unzGoToNextFile");
    p_unzGetCurrentFileInfo64 = dlsym(RTLD_DEFAULT, "unzGetCurrentFileInfo64");
    p_unzOpenCurrentFilePassword = dlsym(RTLD_DEFAULT, "unzOpenCurrentFilePassword");
    p_unzReadCurrentFile = dlsym(RTLD_DEFAULT, "unzReadCurrentFile");
    p_unzCloseCurrentFile = dlsym(RTLD_DEFAULT, "unzCloseCurrentFile");
    p_unzClose = dlsym(RTLD_DEFAULT, "unzClose");
    g_minizipLoaded = (p_zipOpen64 && p_unzOpen64);
    NSLog(@"[Tweak] minizip loaded: %d (zip=%p unz=%p)", g_minizipLoaded, p_zipOpen64, p_unzOpen64);
}

static IMP orig_ZipFiles = NULL, orig_unZipFile = NULL, orig_unZipFilePassword = NULL;

// Recursively add files to a zip archive using minizip C API
static void addFileToZip(zipFile64 zf, NSString *basePath, NSString *relativePath) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *fullPath = [basePath stringByAppendingPathComponent:relativePath];
    BOOL isDir = NO;
    [fm fileExistsAtPath:fullPath isDirectory:&isDir];
    if (isDir) {
        // Add directory entry
        NSString *dirEntry = [relativePath stringByAppendingString:@"/"];
        p_zipOpenNewFileInZip64(zf, dirEntry.UTF8String, NULL, NULL, 0, NULL, 0, NULL, 0, 0, 0);
        p_zipCloseFileInZip(zf);
        for (NSString *item in [fm contentsOfDirectoryAtPath:fullPath error:nil])
            addFileToZip(zf, basePath, [relativePath stringByAppendingPathComponent:item]);
    } else {
        NSData *data = [NSData dataWithContentsOfFile:fullPath];
        if (!data) return;
        // Z_DEFLATED=8, Z_DEFAULT_COMPRESSION=-1
        p_zipOpenNewFileInZip64(zf, relativePath.UTF8String, NULL, NULL, 0, NULL, 0, NULL, 8, -1, data.length > 0xFFFFFFFF);
        p_zipWriteInFileInZip(zf, data.bytes, (unsigned int)data.length);
        p_zipCloseFileInZip(zf);
    }
}

// Hook: -[Zipper ZipFiles:toFilePath:currentDirectory:]
static id hook_ZipFiles(id self, SEL _cmd, id files, id toFilePath, id currentDirectory) {
    @try {
        loadMinizip();
        if (!g_minizipLoaded) return orig_ZipFiles ? ((id(*)(id,SEL,id,id,id))orig_ZipFiles)(self, _cmd, files, toFilePath, currentDirectory) : nil;
        zipFile64 zf = p_zipOpen64(((NSString *)toFilePath).UTF8String, 0); // APPEND_STATUS_CREATE=0
        if (!zf) { NSLog(@"[Tweak] zipOpen64 failed"); return nil; }

        for (id fi in files) {
            NSString *fn = [fi performSelector:NSSelectorFromString(@"fileName")];
            if (fn) addFileToZip(zf, currentDirectory, fn);
        }
        p_zipClose(zf, NULL);

        // Return FileItem if zip was created (matching original behavior)
        if ([[NSFileManager defaultManager] fileExistsAtPath:toFilePath]) {
            Class FI = NSClassFromString(@"FileItem");
            if (FI) {
                id item = [[FI alloc] init];
                ((void(*)(id,SEL,id,id))objc_msgSend)(item, NSSelectorFromString(@"setFilePath:attribute:"), toFilePath, nil);
                return item;
            }
        }
        return nil;
    } @catch (NSException *e) { NSLog(@"[Tweak] Zip error: %@", e); return nil; }
}

// Hook: -[Zipper unZipFile:toPath:currentDirectory:outMessage:]
static id hook_unZipFile(id self, SEL _cmd, id zipPath, id toPath, id currentDir, id *outMsg) {
    @try {
        loadMinizip();
        if (!g_minizipLoaded) return orig_unZipFile ? ((id(*)(id,SEL,id,id,id,id*))orig_unZipFile)(self, _cmd, zipPath, toPath, currentDir, outMsg) : nil;
        // zipPath is a FileItem, get the actual path string
        NSString *zipPathStr = zipPath;
        if ([zipPath respondsToSelector:NSSelectorFromString(@"filePath")])
            zipPathStr = [zipPath performSelector:NSSelectorFromString(@"filePath")];

        unzFile64 uf = p_unzOpen64(((NSString *)zipPathStr).UTF8String);
        if (!uf) { if (outMsg) *outMsg = @"Failed to open zip"; return nil; }

        NSFileManager *fm = [NSFileManager defaultManager];
        NSString *destPath = toPath;
        [fm createDirectoryAtPath:destPath withIntermediateDirectories:YES attributes:nil error:nil];

        char filename[512];
        uint8_t buf[32768];
        int ret = p_unzGoToFirstFile(uf);
        while (ret == 0) {
            p_unzGetCurrentFileInfo64(uf, NULL, filename, sizeof(filename), NULL, 0, NULL, 0);
            NSString *name = [NSString stringWithUTF8String:filename];
            NSString *fullPath = [destPath stringByAppendingPathComponent:name];

            if ([name hasSuffix:@"/"]) {
                [fm createDirectoryAtPath:fullPath withIntermediateDirectories:YES attributes:nil error:nil];
            } else {
                [fm createDirectoryAtPath:[fullPath stringByDeletingLastPathComponent]
                  withIntermediateDirectories:YES attributes:nil error:nil];

                if (p_unzOpenCurrentFilePassword(uf, NULL) == 0) {
                    NSMutableData *fileData = [NSMutableData data];
                    int bytesRead;
                    while ((bytesRead = p_unzReadCurrentFile(uf, buf, sizeof(buf))) > 0)
                        [fileData appendBytes:buf length:bytesRead];
                    p_unzCloseCurrentFile(uf);
                    [fileData writeToFile:fullPath atomically:YES];
                }
            }
            ret = p_unzGoToNextFile(uf);
        }
        p_unzClose(uf);

        if (outMsg) *outMsg = @"OK";

        // Return array of extracted FileItems (matching original behavior)
        NSArray *contents = [fm contentsOfDirectoryAtPath:destPath error:nil];
        if (contents.count > 0) {
            Class FI = NSClassFromString(@"FileItem");
            if (FI) {
                id item = [[FI alloc] init];
                ((void(*)(id,SEL,id,id))objc_msgSend)(item, NSSelectorFromString(@"setFilePath:attribute:"), destPath, nil);
                return @[item];
            }
        }
        return nil;
    } @catch (NSException *e) { NSLog(@"[Tweak] Unzip error: %@", e); if (outMsg) *outMsg = [e reason]; return nil; }
}

// Hook: -[Zipper unZipFile:toPath:currentDirectory:withPassword:outMessage:]
static id hook_unZipFilePassword(id self, SEL _cmd, id zipPath, id toPath, id currentDir, id password, id *outMsg) {
    return hook_unZipFile(self, @selector(unZipFile:toPath:currentDirectory:outMessage:), zipPath, toPath, currentDir, outMsg);
}

#pragma mark - Apps Manager Fix

// Full Apps Manager fix for sandbox-escaped devices.
// LSApplicationProxy properties (localizedName, iconsDictionary, dataContainerURL,
// staticDiskUsage, etc.) return nil without entitlements.
// Fix: Hook setAppProxy: to populate from Info.plist + filesystem directly.
// Hook calculateDiskUsage to walk bundle dirs. Hook tap to use bundle path fallback.

@interface LSApplicationProxy : NSObject
+ (id)applicationProxyForIdentifier:(NSString *)bundleId;
- (NSString *)applicationIdentifier;
- (NSURL *)bundleURL;
- (NSURL *)dataContainerURL;
- (NSString *)localizedName;
- (NSString *)bundleVersion;
- (NSString *)shortVersionString;
- (NSString *)applicationType;
- (NSDictionary *)iconsDictionary;
- (NSNumber *)staticDiskUsage;
- (NSNumber *)dynamicDiskUsage;
@end

@interface LSApplicationWorkspace : NSObject
+ (id)defaultWorkspace;
- (NSArray *)allApplications;
@end

// --- Helper: find app bundle path from bundleId ---
static NSString *findBundlePath(NSString *bundleId) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *appsDir = @"/var/containers/Bundle/Application";
    for (NSString *uuid in [fm contentsOfDirectoryAtPath:appsDir error:nil]) {
        NSString *uuidPath = [appsDir stringByAppendingPathComponent:uuid];
        for (NSString *item in [fm contentsOfDirectoryAtPath:uuidPath error:nil]) {
            if (![item hasSuffix:@".app"]) continue;
            NSString *appPath = [uuidPath stringByAppendingPathComponent:item];
            NSString *plist = [appPath stringByAppendingPathComponent:@"Info.plist"];
            NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:plist];
            if ([info[@"CFBundleIdentifier"] isEqualToString:bundleId]) return appPath;
        }
    }
    // System apps
    for (NSString *item in [fm contentsOfDirectoryAtPath:@"/Applications" error:nil]) {
        if (![item hasSuffix:@".app"]) continue;
        NSString *appPath = [@"/Applications" stringByAppendingPathComponent:item];
        NSString *plist = [appPath stringByAppendingPathComponent:@"Info.plist"];
        NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:plist];
        if ([info[@"CFBundleIdentifier"] isEqualToString:bundleId]) return appPath;
    }
    return nil;
}

// --- Helper: find data container path ---
static NSString *findDataContainer(NSString *bundleId) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *dataDir = @"/var/mobile/Containers/Data/Application";
    for (NSString *uuid in [fm contentsOfDirectoryAtPath:dataDir error:nil]) {
        NSString *uuidPath = [dataDir stringByAppendingPathComponent:uuid];
        NSString *metaPlist = [uuidPath stringByAppendingPathComponent:@".com.apple.mobile_container_manager.metadata.plist"];
        NSDictionary *meta = [NSDictionary dictionaryWithContentsOfFile:metaPlist];
        if ([meta[@"MCMMetadataIdentifier"] isEqualToString:bundleId]) return uuidPath;
    }
    return nil;
}

// --- Helper: find best icon in bundle ---
static NSString *findIconPath(NSString *bundlePath, NSDictionary *infoPlist) {
    NSFileManager *fm = [NSFileManager defaultManager];
    // Try CFBundleIcons -> CFBundlePrimaryIcon -> CFBundleIconFiles
    NSDictionary *icons = infoPlist[@"CFBundleIcons"];
    NSDictionary *primary = icons[@"CFBundlePrimaryIcon"];
    NSArray *iconFiles = primary[@"CFBundleIconFiles"];
    if (!iconFiles) iconFiles = infoPlist[@"CFBundleIconFiles"];

    NSString *bestIcon = nil;
    unsigned long long bestSize = 0;
    if (iconFiles.count > 0) {
        for (NSString *iconName in iconFiles) {
            // Try exact name and @2x/@3x variants
            NSArray *variants = @[
                iconName,
                [iconName stringByAppendingString:@"@2x.png"],
                [iconName stringByAppendingString:@"@3x.png"],
                [iconName stringByAppendingString:@"@2x~iphone.png"],
                [iconName stringByAppendingString:@"@3x~iphone.png"],
                [NSString stringWithFormat:@"%@.png", iconName],
            ];
            for (NSString *v in variants) {
                NSString *full = [bundlePath stringByAppendingPathComponent:v];
                NSDictionary *attrs = [fm attributesOfItemAtPath:full error:nil];
                unsigned long long sz = [attrs fileSize];
                if (sz > bestSize) { bestSize = sz; bestIcon = full; }
            }
        }
    }

    // Fallback: scan for Icon*.png / AppIcon*.png
    if (!bestIcon) {
        for (NSString *file in [fm contentsOfDirectoryAtPath:bundlePath error:nil]) {
            if (([file hasPrefix:@"Icon"] || [file hasPrefix:@"icon"] || [file hasPrefix:@"AppIcon"])
                && [file hasSuffix:@".png"]) {
                NSString *full = [bundlePath stringByAppendingPathComponent:file];
                NSDictionary *attrs = [fm attributesOfItemAtPath:full error:nil];
                unsigned long long sz = [attrs fileSize];
                if (sz > bestSize) { bestSize = sz; bestIcon = full; }
            }
        }
    }
    return bestIcon;
}

// --- Hook: allApplications fallback ---
static IMP orig_allApplications = NULL;
static id hook_allApplications(id self, SEL _cmd) {
    NSArray *origResult = ((id(*)(id,SEL))orig_allApplications)(self, _cmd);
    if (origResult && origResult.count > 0) return origResult;

    NSMutableArray *apps = [NSMutableArray array];
    NSFileManager *fm = [NSFileManager defaultManager];
    void (^scanDir)(NSString *) = ^(NSString *dir) {
        for (NSString *uuid in [fm contentsOfDirectoryAtPath:dir error:nil]) {
            NSString *uuidPath = [dir stringByAppendingPathComponent:uuid];
            for (NSString *item in [fm contentsOfDirectoryAtPath:uuidPath error:nil]) {
                if (![item hasSuffix:@".app"]) continue;
                NSString *plist = [[uuidPath stringByAppendingPathComponent:item] stringByAppendingPathComponent:@"Info.plist"];
                NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:plist];
                NSString *bid = info[@"CFBundleIdentifier"];
                if (bid) {
                    id proxy = [NSClassFromString(@"LSApplicationProxy") applicationProxyForIdentifier:bid];
                    if (proxy) [apps addObject:proxy];
                }
            }
        }
    };
    scanDir(@"/var/containers/Bundle/Application");
    // System apps (flat structure)
    for (NSString *item in [fm contentsOfDirectoryAtPath:@"/Applications" error:nil]) {
        if (![item hasSuffix:@".app"]) continue;
        NSString *plist = [[@"/Applications" stringByAppendingPathComponent:item] stringByAppendingPathComponent:@"Info.plist"];
        NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:plist];
        NSString *bid = info[@"CFBundleIdentifier"];
        if (bid) {
            id proxy = [NSClassFromString(@"LSApplicationProxy") applicationProxyForIdentifier:bid];
            if (proxy) [apps addObject:proxy];
        }
    }
    NSLog(@"[Tweak] Apps Manager: found %lu apps via filesystem", (unsigned long)apps.count);
    return apps;
}

// --- Hook: setAppProxy: — populate name, icon, paths from filesystem ---
static IMP orig_setAppProxy = NULL;
static void hook_setAppProxy(id self, SEL _cmd, id proxy) {
    // Call original first
    ((void(*)(id,SEL,id))orig_setAppProxy)(self, _cmd, proxy);

    NSString *bundleId = [self performSelector:NSSelectorFromString(@"bundleId")];
    if (!bundleId) return;

    NSString *bundlePath = nil;
    NSString *currentFilePath = [self performSelector:NSSelectorFromString(@"filePath")];

    // Fix filePath if missing or inaccessible
    if (!currentFilePath || currentFilePath.length == 0) {
        NSURL *bundleURL = [proxy bundleURL];
        if (bundleURL) bundlePath = [bundleURL path];
        if (!bundlePath) bundlePath = findBundlePath(bundleId);
        if (bundlePath) {
            ((void(*)(id,SEL,id))objc_msgSend)(self, NSSelectorFromString(@"setFilePath:"), bundlePath);
        }
    } else {
        bundlePath = currentFilePath;
    }

    // Fix display name — always prefer Info.plist name over proxy
    if (bundlePath) {
        NSString *plist = [bundlePath stringByAppendingPathComponent:@"Info.plist"];
        NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:plist];
        NSString *name = info[@"CFBundleDisplayName"];
        if (!name) name = info[@"CFBundleName"];
        if (!name) name = [proxy localizedName];
        if (!name) name = bundleId;
        ((void(*)(id,SEL,id))objc_msgSend)(self, NSSelectorFromString(@"setAFileName:"), name);
    }

    // Fix icon path
    NSString *iconPath = ((id(*)(id,SEL))objc_msgSend)(self, NSSelectorFromString(@"iconPath"));
    if (!iconPath && bundlePath) {
        NSString *plist = [bundlePath stringByAppendingPathComponent:@"Info.plist"];
        NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:plist];
        NSString *found = findIconPath(bundlePath, info);
        if (found) {
            ((void(*)(id,SEL,id))objc_msgSend)(self, NSSelectorFromString(@"setIconPath:"), found);
        }
    }

    // Fix document path
    NSString *docPath = ((id(*)(id,SEL))objc_msgSend)(self, NSSelectorFromString(@"documentPath"));
    if (!docPath) {
        NSURL *dataURL = [proxy dataContainerURL];
        if (dataURL) docPath = [dataURL path];
        if (!docPath) docPath = findDataContainer(bundleId);
        if (docPath) {
            ((void(*)(id,SEL,id))objc_msgSend)(self, NSSelectorFromString(@"setDocumentPath:"), docPath);
        }
    }

    // Fix version
    NSString *ver = ((id(*)(id,SEL))objc_msgSend)(self, NSSelectorFromString(@"version"));
    if (!ver || ver.length == 0) {
        ver = [proxy bundleVersion];
        if (!ver && bundlePath) {
            NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:
                [bundlePath stringByAppendingPathComponent:@"Info.plist"]];
            ver = info[@"CFBundleShortVersionString"];
            if (!ver) ver = info[@"CFBundleVersion"];
        }
        if (ver) ((void(*)(id,SEL,id))objc_msgSend)(self, NSSelectorFromString(@"setVersion:"), ver);
    }
}


// --- Hook: browserView:didSelectItemAtIndexPath: — fallback to bundle path ---
static IMP orig_didSelectItem = NULL;
static void hook_didSelectItem(id self, SEL _cmd, id browserView, id indexPath) {
    // Get the selected item
    id fileList = ((id(*)(id,SEL))objc_msgSend)(self, NSSelectorFromString(@"fileList"));
    NSUInteger row = ((NSUInteger(*)(id,SEL))objc_msgSend)(indexPath, @selector(row));
    id item = ((id(*)(id,SEL,NSUInteger))objc_msgSend)(fileList, NSSelectorFromString(@"objectAtIndex:"), row);

    NSString *docPath = ((id(*)(id,SEL))objc_msgSend)(item, NSSelectorFromString(@"documentPath"));
    NSString *bundlePath = [item performSelector:NSSelectorFromString(@"filePath")];

    // If documentPath is nil but bundlePath exists, set documentPath to bundlePath
    // so the original handler can navigate there instead of showing error
    if (!docPath && bundlePath) {
        ((void(*)(id,SEL,id))objc_msgSend)(item, NSSelectorFromString(@"setDocumentPath:"), bundlePath);
    }

    // Call original
    ((void(*)(id,SEL,id,id))orig_didSelectItem)(self, _cmd, browserView, indexPath);
}

#pragma mark - License / Integrity Bypass

// Suppress "Main binary was modified" and "Not activated" alerts.
// +[TGAlertController showAlertWithTitle:text:cancelButton:otherButtons:completion:]
// checks the text parameter; if it's the "binary was modified" integrity alert, swallow it.
static IMP orig_showAlert = NULL;
static id hook_showAlertWithTitle(id self, SEL _cmd, id title, id text, id cancelButton, id otherButtons, id completion) {
    NSString *textStr = text;
    if ([textStr isKindOfClass:[NSString class]]) {
        if ([textStr containsString:@"binary was modified"] ||
            [textStr containsString:@"reinstall Filza"]) {
            NSLog(@"[Tweak] Suppressed integrity alert");
            return nil;
        }
    }
    // Pass through all other alerts
    return ((id(*)(id,SEL,id,id,id,id,id))orig_showAlert)(self, _cmd, title, text, cancelButton, otherButtons, completion);
}

#pragma mark - Tweak state files

// <container>/Library/FilzaJailed: small plists owned by the tweak. They are
// inside the container, so they are readable before the sandbox is opened.
static NSString *tweakStatePath(NSString *name) {
    NSString *library = [NSSearchPathForDirectoriesInDomains(
        NSLibraryDirectory, NSUserDomainMask, YES) firstObject];
    NSString *directory = [library stringByAppendingPathComponent:@"FilzaJailed"];
    [[NSFileManager defaultManager] createDirectoryAtPath:directory
                              withIntermediateDirectories:YES
                                               attributes:nil error:nil];
    return [directory stringByAppendingPathComponent:name];
}

#pragma mark - Activation (device serial for Filza's own licensing)

// Filza activates per device: it asks its root helper for the serial number
// and UDID ("device-info"), sends them to tigisoftware.com and stores the
// signed answer. Without the helper the serial is "UNKNOWN", so a purchased
// license can never be activated. Nothing about the license check is
// changed here; the tweak only answers "device-info" with the real values.
//
// Sources, readable once the sandbox is open:
//   serial  /var/mobile/Library/Logs/AppleSupport/general.log  ("serial":"…")
//   UDID    com.apple.appstored ArcadeDeviceGUID (same string as the UDID)
// The last values found are kept in device.plist so that launches which
// start before the sandbox is open still report the right serial.

static NSString *readDeviceSerial(void) {
    NSString *log = [NSString stringWithContentsOfFile:
        @"/var/mobile/Library/Logs/AppleSupport/general.log"
        encoding:NSUTF8StringEncoding error:nil];
    if (!log) return nil;
    NSRegularExpression *pattern = [NSRegularExpression
        regularExpressionWithPattern:@"\"serial\"\\s*:\\s*\"([A-Z0-9]{8,16})\""
                             options:0 error:nil];
    NSTextCheckingResult *match = [pattern firstMatchInString:log options:0
        range:NSMakeRange(0, MIN(log.length, (NSUInteger)1024))];
    return match ? [log substringWithRange:[match rangeAtIndex:1]] : nil;
}

static NSString *readDeviceUDID(void) {
    NSDictionary *store = [NSDictionary dictionaryWithContentsOfFile:
        @"/var/mobile/Library/Preferences/com.apple.appstored.plist"];
    NSString *value = store[@"ArcadeDeviceGUID"];
    if (![value isKindOfClass:[NSString class]]) return nil;
    NSRegularExpression *pattern = [NSRegularExpression
        regularExpressionWithPattern:@"^([0-9A-Fa-f]{8}-[0-9A-Fa-f]{16}|[0-9a-f]{40})$"
                             options:0 error:nil];
    return [pattern numberOfMatchesInString:value options:0
        range:NSMakeRange(0, value.length)] ? value : nil;
}

static NSDictionary *deviceInfoForActivation(void) {
    NSString *cachePath = tweakStatePath(@"device.plist");
    NSMutableDictionary *info = [NSMutableDictionary
        dictionaryWithDictionary:[NSDictionary dictionaryWithContentsOfFile:cachePath] ?: @{}];
    NSString *serial = readDeviceSerial();
    NSString *udid = readDeviceUDID();
    BOOL changed = NO;
    if (serial && ![info[@"__s"] isEqual:serial]) { info[@"__s"] = serial; changed = YES; }
    if (udid && ![info[@"__u"] isEqual:udid]) { info[@"__u"] = udid; changed = YES; }
    if (changed) [info writeToFile:cachePath atomically:YES];
    return info.count ? info : nil;
}

// -[TGRootFileManager getDeviceInfo] -> @{@"__s": serial, @"__u": udid}
static id hook_getDeviceInfo(id self, SEL _cmd) {
    return deviceInfoForActivation();
}

#pragma mark - Look choice (new / classic) kept in a file

// Filza 5 asks "new look or classic look" when it finds no LookChosen flag.
// The choice is mirrored into look.plist; when the flag is missing but the
// file exists, the saved look is applied again instead of asking.

static IMP orig_applyLook = NULL;
static void hook_applyLook(id self, SEL _cmd, BOOL newLook) {
    ((void(*)(id,SEL,BOOL))orig_applyLook)(self, _cmd, newLook);
    [@{@"newLook": @(newLook)} writeToFile:tweakStatePath(@"look.plist") atomically:YES];
    NSLog(@"[Tweak] look saved: %@", newLook ? @"new" : @"classic");
}

static IMP orig_shouldAskForLook = NULL;
static BOOL hook_shouldAskForLook(id self, SEL _cmd) {
    NSDictionary *saved = [NSDictionary dictionaryWithContentsOfFile:tweakStatePath(@"look.plist")];
    NSNumber *newLook = saved[@"newLook"];
    if (![newLook isKindOfClass:[NSNumber class]]) {
        // Nothing saved yet: let Filza decide (it may ask once).
        return ((BOOL(*)(id,SEL))orig_shouldAskForLook)(self, _cmd);
    }
    id defaults = ((id(*)(id,SEL))objc_msgSend)(NSClassFromString(@"TGUserDefaults"),
        NSSelectorFromString(@"standardUserDefaults"));
    id chosen = ((id(*)(id,SEL,id))objc_msgSend)(defaults,
        NSSelectorFromString(@"objectForKey:"), @"LookChosen");
    if (!chosen) {
        // The flag was lost: restore the look the way Filza's own handler does.
        Class preferences = NSClassFromString(@"TGPreferences");
        ((void(*)(id,SEL,BOOL))objc_msgSend)(preferences,
            NSSelectorFromString(@"applyLook:"), newLook.boolValue);
        ((void(*)(id,SEL,id,id))objc_msgSend)(defaults,
            NSSelectorFromString(@"setObject:forKey:"), @YES, @"LookChosen");
        ((BOOL(*)(id,SEL))objc_msgSend)(defaults, NSSelectorFromString(@"synchronize"));
        id themes = ((id(*)(id,SEL))objc_msgSend)(NSClassFromString(@"ThemeManager"),
            NSSelectorFromString(@"sharedInstance"));
        if ([themes respondsToSelector:NSSelectorFromString(@"reloadIconTheme")]) {
            ((void(*)(id,SEL))objc_msgSend)(themes, NSSelectorFromString(@"reloadIconTheme"));
        }
        NSLog(@"[Tweak] look restored from file: %@", newLook.boolValue ? @"new" : @"classic");
    }
    return NO;
}

#pragma mark - Auto-chown app bundles on navigate

// Lazy, per-.app chown: when Filza lists any path inside
// /var/containers/Bundle/Application/<UUID>/<Name>.app[/...], run
// apfs_own_tree on that .app (one time) to flip everything to 501:501.

static NSMutableSet<NSString *> *g_chowned_apps = nil;
static dispatch_queue_t g_chown_queue = NULL;

// Returns the .app root path for any path inside a Bundle/Application/<UUID>/<Name>.app,
// or nil if the path isn't inside one.
static NSString *app_root_for_path(NSString *path) {
    if (![path hasPrefix:@"/var/containers/Bundle/Application/"]) return nil;
    NSArray<NSString *> *comps = [path pathComponents];
    for (NSUInteger i = 0; i < comps.count; i++) {
        if ([comps[i] hasSuffix:@".app"]) {
            return [NSString pathWithComponents:
                [comps subarrayWithRange:NSMakeRange(0, i + 1)]];
        }
    }
    return nil;
}

// apfs_own writes through the Darksword kernel primitive. On the Terminus
// path (iOS 27.0 - 27.2.1) that primitive is never set up.
static BOOL g_legacy_krw_ready = NO;

static void ensure_app_chowned_async(NSString *path) {
    if (!g_legacy_krw_ready) return;
    NSString *appRoot = app_root_for_path(path);
    if (!appRoot) return;

    @synchronized(g_chowned_apps) {
        if ([g_chowned_apps containsObject:appRoot]) return;
        [g_chowned_apps addObject:appRoot];
    }

    dispatch_async(g_chown_queue, ^{
        NSLog(@"[Tweak] auto-chown: %@", appRoot);
        apfs_own_tree([appRoot UTF8String], 501, 501);
    });
}

static BOOL own_unblock_listing(NSString *path);
static IMP orig_contentsOfDirectory = NULL;
static id hook_contentsOfDirectory(id self, SEL _cmd, id path, NSError **error) {
    if ([path isKindOfClass:[NSString class]]) {
        ensure_app_chowned_async((NSString *)path);
    }
    id listing = ((id(*)(id,SEL,id,NSError**))orig_contentsOfDirectory)(self, _cmd, path, error);
    if (!listing && [path isKindOfClass:[NSString class]] &&
        own_unblock_listing((NSString *)path)) {
        if (error) *error = nil;
        listing = ((id(*)(id,SEL,id,NSError**))orig_contentsOfDirectory)(self, _cmd, path, error);
    }
    return listing;
}

#pragma mark - Ownership on demand (iOS 27.0 - 27.2.1)

// The sandbox escape opens the sandbox only; files of root or _installd are
// still protected by Unix permissions, and the process credential cannot be
// changed (it lives in read-only kernel memory). Instead, right before Filza
// creates, replaces, moves, deletes or re-attributes something it may not
// modify, the items in the way are handed to the current user in the APFS
// inode. Nothing happens for paths that are already writable.

enum {
    OwnItem = 1 << 0,    // the path itself, if it exists
    OwnParent = 1 << 1,  // its nearest existing ancestor directory
    OwnTree = 1 << 2,    // the path and every directory below it
    OwnAlways = 1 << 3,  // attribute changes need ownership, not write access
};

typedef struct {
    const char *selector;
    int roles[2];        // for the first and second path argument
    int pathIndex[2];    // argument positions (0-based, after self/_cmd), -1 = none
    int flagsIndex;      // open(2) flags argument, -1 = none
} OwnSpec;

static const OwnSpec kOwnSpecs[] = {
    {"createDirectoryAtPath:withIntermediateDirectories:attributes:error:", {OwnParent}, {0, -1}, -1},
    {"createDirectoryAtURL:withIntermediateDirectories:attributes:error:", {OwnParent}, {0, -1}, -1},
    {"createFileAtPath:contents:attributes:", {OwnParent | OwnItem}, {0, -1}, -1},
    {"createSymbolicLinkAtPath:withDestinationPath:error:", {OwnParent}, {0, -1}, -1},
    {"createSymbolicLinkAtURL:withDestinationURL:error:", {OwnParent}, {0, -1}, -1},
    {"createHardLinkAtPath:withDestinationPath:error:", {OwnParent}, {0, -1}, -1},
    {"moveItemAtPath:toPath:error:", {OwnParent | OwnItem, OwnParent | OwnItem}, {0, 1}, -1},
    {"moveItemAtURL:toURL:error:", {OwnParent | OwnItem, OwnParent | OwnItem}, {0, 1}, -1},
    {"moveItemAtPathEx:toPath:error:", {OwnParent | OwnItem, OwnParent | OwnItem}, {0, 1}, -1},
    {"moveItemAtURLEx:toURL:error:", {OwnParent | OwnItem, OwnParent | OwnItem}, {0, 1}, -1},
    {"asyncMoveItemAtURL:toURL:completion:", {OwnParent | OwnItem, OwnParent | OwnItem}, {0, 1}, -1},
    {"asyncMoveItemAtURLEx:toURL:completion:", {OwnParent | OwnItem, OwnParent | OwnItem}, {0, 1}, -1},
    {"renameExclusiveAtPath:toPath:", {OwnParent | OwnItem, OwnParent}, {0, 1}, -1},
    {"copyItemAtPath:toPath:error:", {OwnParent | OwnTree}, {1, -1}, -1},
    {"copyItemAtURL:toURL:error:", {OwnParent | OwnTree}, {1, -1}, -1},
    {"copyItemAtPathEx:toPath:error:", {OwnParent | OwnTree}, {1, -1}, -1},
    {"copyItemAtURLEx:toURL:error:", {OwnParent | OwnTree}, {1, -1}, -1},
    {"asyncCopyItemAtURL:toURL:completion:", {OwnParent | OwnTree}, {1, -1}, -1},
    {"asyncCopyItemAtURLEx:toURL:completion:", {OwnParent | OwnTree}, {1, -1}, -1},
    {"copyReplacingItemAtPath:toPath:exists:error:", {OwnParent | OwnItem}, {1, -1}, -1},
    {"mergeFolderAtURL:intoURL:error:option:", {OwnParent | OwnTree}, {1, -1}, -1},
    {"removeItemAtPath:error:", {OwnParent | OwnTree}, {0, -1}, -1},
    {"removeItemAtURL:error:", {OwnParent | OwnTree}, {0, -1}, -1},
    {"removeItemAtPathEx:error:", {OwnParent | OwnTree}, {0, -1}, -1},
    {"removeItemAtURLEx:error:", {OwnParent | OwnTree}, {0, -1}, -1},
    {"unlink:", {OwnParent}, {0, -1}, -1},
    {"rmdir:", {OwnParent}, {0, -1}, -1},
    {"mkdir:mode:", {OwnParent}, {0, -1}, -1},
    {"setAttributes:ofItemAtPath:error:", {OwnItem | OwnAlways}, {1, -1}, -1},
    {"setAttributesEx:ofItemAtPath:error:", {OwnItem | OwnAlways}, {1, -1}, -1},
    {"setChown:addChmod:path:error:", {OwnItem | OwnAlways}, {2, -1}, -1},
    {"setExtendedAttributes:ofItemAtPath:error:", {OwnItem}, {1, -1}, -1},
    {"setxattr:name:value:position:option:", {OwnItem}, {0, -1}, -1},
    {"setTagValue:forItemAtPath:", {OwnItem}, {1, -1}, -1},
    {"replaceFileAtPath:withData:", {OwnParent | OwnItem}, {0, -1}, -1},
    {"openFile:withFlags:", {OwnParent | OwnItem}, {0, -1}, 1},
    {"fileDescriptorForFileAtPath:withFlags:andModes:", {OwnParent | OwnItem}, {0, -1}, 1},
    {"writeToFilePrivileged:atomically:", {OwnParent | OwnItem}, {0, -1}, -1},
};

static NSMapTable *g_own_originals;   // Method -> NSValue(IMP)
static NSMapTable *g_own_specs;       // Method -> NSValue(const OwnSpec *)
static NSMutableSet<NSString *> *g_own_refused;
static const NSUInteger kOwnBatchLimit = 96;

static BOOL own_needed(NSString *path, BOOL always) {
    struct stat st;
    const char *fs = path.fileSystemRepresentation;
    if (lstat(fs, &st) != 0 || S_ISLNK(st.st_mode)) return NO;
    if (st.st_uid == getuid()) return NO;
    if (!always && access(fs, S_ISDIR(st.st_mode) ? (W_OK | X_OK) : W_OK) == 0) {
        return NO;
    }
    struct statfs volume;
    if (statfs(fs, &volume) != 0 || (volume.f_flags & MNT_RDONLY)) return NO;
    // Changing these breaks code-signature or FairPlay validation of the app.
    for (NSString *part in path.pathComponents) {
        if ([part isEqualToString:@"_CodeSignature"] ||
            [part isEqualToString:@"SC_Info"]) return NO;
    }
    @synchronized (g_own_refused) {
        if ([g_own_refused containsObject:path]) return NO;
    }
    return YES;
}

static void own_collect(NSMutableOrderedSet<NSString *> *out, NSString *path,
                        int roles) {
    if (!path.length || !path.isAbsolutePath) return;
    path = path.stringByStandardizingPath;
    NSString *home = NSHomeDirectory();
    if (home.length && [path hasPrefix:home]) return;
    const BOOL always = (roles & OwnAlways) != 0;
    if (roles & OwnParent) {
        NSString *parent = path.stringByDeletingLastPathComponent;
        struct stat st;
        while (parent.length > 1 &&
               lstat(parent.fileSystemRepresentation, &st) != 0) {
            parent = parent.stringByDeletingLastPathComponent;
        }
        if (own_needed(parent, NO)) [out addObject:parent];
    }
    if (roles & (OwnItem | OwnTree)) {
        if (own_needed(path, always)) [out addObject:path];
    }
    if (roles & OwnTree) {
        struct stat st;
        if (lstat(path.fileSystemRepresentation, &st) == 0 &&
            S_ISDIR(st.st_mode)) {
            NSDirectoryEnumerator *walker =
                [NSFileManager.defaultManager enumeratorAtPath:path];
            for (NSString *relative in walker) {
                if (out.count >= kOwnBatchLimit) break;
                NSString *child = [path stringByAppendingPathComponent:relative];
                if (lstat(child.fileSystemRepresentation, &st) == 0 &&
                    S_ISDIR(st.st_mode) && own_needed(child, NO)) {
                    [out addObject:child];
                }
            }
        }
    }
}

static void own_prepare(NSOrderedSet<NSString *> *paths) {
    if (!paths.count) return;
    NSArray<NSString *> *list = paths.array;
    if (list.count > kOwnBatchLimit) {
        list = [list subarrayWithRange:NSMakeRange(0, kOwnBatchLimit)];
    }
    NSLog(@"[Tweak] taking ownership of %lu item(s): %@",
          (unsigned long)list.count, list.firstObject);
    int changed = terminus_take_ownership(list);
    NSLog(@"[Tweak] ownership changed for %d item(s)", changed);
    // Whatever is still not ours is not tried again in this launch.
    @synchronized (g_own_refused) {
        for (NSString *path in list) {
            struct stat st;
            if (lstat(path.fileSystemRepresentation, &st) == 0 &&
                st.st_uid != getuid()) [g_own_refused addObject:path];
        }
    }
}

static NSString *own_path_argument(Method method, int index, void *raw) {
    if (!raw) return nil;
    char *type = method_copyArgumentType(method, 2 + (unsigned)index);
    NSString *path = nil;
    if (type && type[0] == '@') {
        id object = (__bridge id)raw;
        if ([object isKindOfClass:NSURL.class]) {
            path = [(NSURL *)object isFileURL] ? [(NSURL *)object path] : nil;
        } else if ([object isKindOfClass:NSString.class]) {
            path = object;
        }
    } else if (type && (type[0] == '*' || (type[0] == 'r' && type[1] == '*'))) {
        path = [NSFileManager.defaultManager
            stringWithFileSystemRepresentation:raw length:strlen(raw)];
    }
    free(type);
    return path;
}

static BOOL own_is_bundle_path(NSString *path);
static BOOL own_window_ensure(BOOL hold, BOOL *openedNow);
static void own_window_release(void);

// Every hooked method takes at most five register-sized, non-floating
// arguments, so one forwarder fits all of them.
static void *hook_own_forward(id self, SEL _cmd, void *a0, void *a1, void *a2,
                              void *a3, void *a4) {
    Method method = class_getInstanceMethod(object_getClass(self), _cmd);
    IMP original = [[g_own_originals objectForKey:(__bridge id)(void *)method]
        pointerValue];
    const OwnSpec *spec = [[g_own_specs objectForKey:(__bridge id)(void *)method]
        pointerValue];
    void *arguments[5] = {a0, a1, a2, a3, a4};
    BOOL held = NO;
    if (spec && original) {
        @autoreleasepool {
            BOOL writes = YES;
            if (spec->flagsIndex >= 0) {
                int flags = (int)(intptr_t)arguments[spec->flagsIndex];
                writes = (flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC |
                                   O_APPEND)) != 0;
            }
            if (writes) {
                // Foundation does this work with calls that are not rebound,
                // so a bundle window is opened up front and held.
                for (int i = 0; i < 2 && !held; ++i) {
                    if (spec->pathIndex[i] < 0 ||
                        !(spec->roles[i] & (OwnItem | OwnParent | OwnTree))) {
                        continue;
                    }
                    NSString *path = own_path_argument(method,
                        spec->pathIndex[i], arguments[spec->pathIndex[i]]);
                    if (own_is_bundle_path(path.stringByStandardizingPath)) {
                        held = own_window_ensure(YES, NULL);
                    }
                }
                NSMutableOrderedSet<NSString *> *needed =
                    [NSMutableOrderedSet orderedSet];
                for (int i = 0; i < 2; ++i) {
                    if (spec->pathIndex[i] < 0) continue;
                    own_collect(needed, own_path_argument(method,
                        spec->pathIndex[i], arguments[spec->pathIndex[i]]),
                        spec->roles[i]);
                }
                own_prepare(needed);
            }
        }
    }
    if (!original) {
        if (held) own_window_release();
        return NULL;
    }
    void *result = ((void *(*)(id, SEL, void *, void *, void *, void *, void *))
        original)(self, _cmd, a0, a1, a2, a3, a4);
    if (held) own_window_release();
    return result;
}

static void install_own_hook(Class cls, const OwnSpec *spec) {
    Method method = class_getInstanceMethod(cls, sel_registerName(spec->selector));
    if (!method || method_getNumberOfArguments(method) > 7) return;
    if ([g_own_originals objectForKey:(__bridge id)(void *)method]) return;
    [g_own_originals setObject:[NSValue valueWithPointer:
        method_getImplementation(method)] forKey:(__bridge id)(void *)method];
    [g_own_specs setObject:[NSValue valueWithPointer:spec]
                    forKey:(__bridge id)(void *)method];
    method_setImplementation(method, (IMP)hook_own_forward);
}

static void installOwnershipHooks(void) {
    if (!terminus_os_supported()) return;
    NSPointerFunctionsOptions keys = NSPointerFunctionsOpaqueMemory |
        NSPointerFunctionsOpaquePersonality;
    g_own_originals = [[NSMapTable alloc] initWithKeyOptions:keys
        valueOptions:NSPointerFunctionsStrongMemory capacity:64];
    g_own_specs = [[NSMapTable alloc] initWithKeyOptions:keys
        valueOptions:NSPointerFunctionsStrongMemory capacity:64];
    g_own_refused = [NSMutableSet new];   // this file is not ARC
    Class rfm = NSClassFromString(@"TGRootFileManager");
    const size_t count = sizeof(kOwnSpecs) / sizeof(kOwnSpecs[0]);
    for (size_t i = 0; i < count; ++i) {
        const OwnSpec *spec = &kOwnSpecs[i];
        if (strcmp(spec->selector, "writeToFilePrivileged:atomically:") == 0) {
            // Categories of Filza's own; each class has its own method.
            for (Class cls in @[NSString.class, NSDictionary.class,
                                NSMutableDictionary.class]) {
                install_own_hook(cls, spec);
            }
        } else if (rfm) {
            // Only methods TGRootFileManager defines itself.
            Method mine = class_getInstanceMethod(rfm,
                sel_registerName(spec->selector));
            Method inherited = class_getInstanceMethod(
                class_getSuperclass(rfm), sel_registerName(spec->selector));
            if (mine && mine != inherited) install_own_hook(rfm, spec);
        }
    }
    NSLog(@"[Tweak] ownership hooks installed: %lu",
          (unsigned long)g_own_originals.count);
}

#pragma mark - Unblock on denial (iOS 27.0 - 27.2.1)

static void presentEscapeAlert(NSString *title, NSString *message, int tries);

// Filza does most of its file work with plain libc calls. Those are rebound
// in Filza's own images: when one fails with EACCES/EPERM, the item that
// blocks it (a directory on the way that cannot be searched, the parent that
// cannot be written, or the item itself) is handed to the current user and
// the call is repeated once. Calls that succeed cost nothing extra.

enum {
    NeedRead = 1 << 0,    // read the item (and search it, for a directory)
    NeedWrite = 1 << 1,   // write the item
    NeedCreate = 1 << 2,  // write the parent if the item does not exist
    NeedEntry = 1 << 3,   // write the parent (add, remove or rename an entry)
    NeedOwn = 1 << 4,     // be the owner (chmod, chown, times, flags)
};

static BOOL g_own_active;             // set once the sandbox is open
static BOOL g_own_alerted;
static __thread int t_own_busy;
static unsigned g_own_rebound;

static int (*o_open)(const char *, int, ...);
static int (*o_openat)(int, const char *, int, ...);
static FILE *(*o_fopen)(const char *, const char *);
static DIR *(*o_opendir)(const char *);
static int (*o_unlink)(const char *);
static int (*o_unlinkat)(int, const char *, int);
static int (*o_rmdir)(const char *);
static int (*o_remove)(const char *);
static int (*o_rename)(const char *, const char *);
static int (*o_renamex_np)(const char *, const char *, unsigned int);
static int (*o_mkdir)(const char *, mode_t);
static int (*o_mkdirat)(int, const char *, mode_t);
static int (*o_mkfifo)(const char *, mode_t);
static int (*o_link)(const char *, const char *);
static int (*o_linkat)(int, const char *, int, const char *, int);
static int (*o_symlink)(const char *, const char *);
static int (*o_symlinkat)(const char *, int, const char *);
static int (*o_chmod)(const char *, mode_t);
static int (*o_fchmodat)(int, const char *, mode_t, int);
static int (*o_chown)(const char *, uid_t, gid_t);
static int (*o_lchown)(const char *, uid_t, gid_t);
static int (*o_lchflags)(const char *, __uint32_t);
static int (*o_utime)(const char *, const struct utimbuf *);
static int (*o_setxattr)(const char *, const char *, const void *, size_t,
                         u_int32_t, int);
static int (*o_stat)(const char *, struct stat *);
static int (*o_lstat)(const char *, struct stat *);
static int (*o_fstatat)(int, const char *, struct stat *, int);
static int (*o_access)(const char *, int);
static ssize_t (*o_readlink)(const char *, char *, size_t);
static int (*o_statfs)(const char *, struct statfs *);

static BOOL own_candidate_allowed(NSString *path, const struct stat *st,
                                  BOOL forWrite) {
    static NSSet<NSString *> *never;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        never = [[NSSet alloc] initWithObjects:@"/", @"/private",
            @"/private/var", nil];   // this file is not ARC
    });
    if ([never containsObject:path]) return NO;
    // Browsing takes directories only from root: root still reaches them
    // whoever owns them. A file of another user may be taken for reading as
    // well; its former owner keeps access through the mirrored mode bits
    // (see own_keep_former_owner_access). Modifying is the user's decision.
    if (!forWrite && st->st_uid != 0 && !S_ISREG(st->st_mode)) return NO;
    struct statfs volume;
    if (statfs(path.fileSystemRepresentation, &volume) != 0 ||
        (volume.f_flags & MNT_RDONLY)) return NO;
    for (NSString *part in path.pathComponents) {
        if ([part isEqualToString:@"_CodeSignature"] ||
            [part isEqualToString:@"SC_Info"]) return NO;
    }
    @synchronized (g_own_refused) {
        if ([g_own_refused containsObject:path]) return NO;
    }
    return YES;
}

// What has to become ours next for the operation on `path` to go through;
// nil when nothing is in the way or it is something we may not touch. An
// item that is already ours but lacks owner permission bits gets them here.
static NSString *own_first_blocker(NSString *path, int need) {
    const uid_t me = getuid();
    const BOOL forWrite = (need & ~NeedRead) != 0;
    for (int pass = 0; pass < 64; ++pass) {
        NSString *blocker = nil;
        int wanted = 0;
        struct stat st;
        NSArray<NSString *> *parts = path.pathComponents;
        NSString *current = @"/";
        BOOL missing = NO;
        for (NSUInteger i = 1; i + 1 < parts.count && !blocker; ++i) {
            current = [current stringByAppendingPathComponent:parts[i]];
            if (stat(current.fileSystemRepresentation, &st) != 0) {
                missing = YES;
                break;
            }
            if (S_ISDIR(st.st_mode) &&
                access(current.fileSystemRepresentation, X_OK) != 0) {
                blocker = current;
                wanted = S_IXUSR;
            }
        }
        if (missing) return nil;
        if (!blocker) {
            const char *fs = path.fileSystemRepresentation;
            const BOOL exists = lstat(fs, &st) == 0;
            if (!exists && errno != ENOENT) return nil;
            struct stat item = st;
            NSString *parent = path.stringByDeletingLastPathComponent;
            if (((need & NeedEntry) || ((need & NeedCreate) && !exists)) &&
                access(parent.fileSystemRepresentation, W_OK | X_OK) != 0) {
                blocker = parent;
                wanted = S_IWUSR | S_IXUSR;
            } else if (exists && (need & NeedEntry) &&
                       stat(parent.fileSystemRepresentation, &st) == 0 &&
                       (st.st_mode & S_ISVTX) && st.st_uid != me &&
                       item.st_uid != me && !S_ISLNK(item.st_mode)) {
                blocker = path;     // sticky directory: only the owner removes
            } else if (exists && !S_ISLNK(item.st_mode)) {
                int mode = 0;
                if (need & NeedRead) {
                    mode |= R_OK | (S_ISDIR(item.st_mode) ? X_OK : 0);
                }
                if (need & NeedWrite) mode |= W_OK;
                if ((need & NeedOwn) && item.st_uid != me) {
                    blocker = path;
                } else if (mode && access(fs, mode) != 0) {
                    blocker = path;
                    wanted = ((mode & R_OK) ? S_IRUSR : 0) |
                        ((mode & W_OK) ? S_IWUSR : 0) |
                        ((mode & X_OK) ? S_IXUSR : 0);
                }
            }
        }
        if (!blocker) return nil;
        if (lstat(blocker.fileSystemRepresentation, &st) != 0 ||
            S_ISLNK(st.st_mode)) return nil;
        if (st.st_uid != me) {
            return own_candidate_allowed(blocker, &st, forWrite) ? blocker : nil;
        }
        // Ours already: the owner bits are what is missing.
        if (!wanted || (st.st_mode & wanted) == (mode_t)wanted ||
            (o_chmod ?: chmod)(blocker.fileSystemRepresentation,
                               (st.st_mode & 07777) | wanted) != 0) {
            return nil;
        }
    }
    return nil;
}

static NSString *own_absolute(int dirfd, const char *cpath) {
    if (!cpath || !cpath[0]) return nil;
    NSString *path = [NSFileManager.defaultManager
        stringWithFileSystemRepresentation:cpath length:strlen(cpath)];
    if (cpath[0] != '/') {
        char base[MAXPATHLEN];
        if (dirfd == AT_FDCWD) {
            if (!getcwd(base, sizeof base)) return nil;
        } else if (fcntl(dirfd, F_GETPATH, base) != 0) {
            return nil;
        }
        path = [@(base) stringByAppendingPathComponent:path];
    }
    path = path.stringByStandardizingPath;
    for (NSString *alias in @[@"/var", @"/tmp", @"/etc"]) {
        if ([path isEqualToString:alias] ||
            [path hasPrefix:[alias stringByAppendingString:@"/"]]) {
            path = [@"/private" stringByAppendingString:path];
            break;
        }
    }
    NSString *home = NSHomeDirectory().stringByStandardizingPath;
    if ([home hasPrefix:@"/var/"]) home = [@"/private" stringByAppendingString:home];
    if (home.length && [path hasPrefix:home]) return nil;
    return path;
}

// An item taken from a user other than root: that user (a daemon such as
// CommCenter, running as _wireless) is now "other" for it. Copy the owner
// bits to the group and other bits so it keeps the access it had: the group
// is left unchanged, and a member of it is checked against the group bits.
static void own_keep_former_owner_access(NSString *path, uid_t former,
                                         const struct stat *now) {
    if (former == 0 || former == now->st_uid) return;
    const mode_t mode = now->st_mode & 07777;
    const mode_t wider = mode | ((mode & S_IRWXU) >> 3) | ((mode & S_IRWXU) >> 6);
    if (wider == mode) return;
    int rc = (o_chmod ?: chmod)(path.fileSystemRepresentation, wider);
    NSLog(@"[Tweak] %@ taken from uid %u: mode %o -> %o (%d)", path, former,
          mode, wider, rc);
}

static void own_report_failure(void) {
    NSString *reason = @(terminus_ownership_error());
    if (g_own_alerted) return;
    g_own_alerted = YES;
    NSString *message = [NSString stringWithFormat:
        @"The item could not be handed to the current user, so the operation "
        @"was denied.\n%@\nNot tried again until the app is reopened.", reason];
    dispatch_async(dispatch_get_main_queue(), ^{
        presentEscapeAlert(@"Permission change failed", message, 0);
    });
}

// App bundles: the sandbox denies every write below this directory, whoever
// owns the files. A write there opens a window (terminus_bundle_window) that
// stays open while such writes keep coming and closes after a short pause,
// when the app leaves the foreground, or at the next launch if the app was
// killed in between. While it is open no app can be launched (every bundle
// is seen under a different path), and if this process dies before closing
// it that lasts until the device restarts, so it is kept as short as
// possible.
static NSString *const kOwnBundleRoot = @"/private/var/containers/Bundle/";
static const CFTimeInterval kOwnWindowIdle = 1.0;
static pthread_mutex_t g_window_mutex = PTHREAD_MUTEX_INITIALIZER;
static BOOL g_window_open;
static BOOL g_window_failed;
static BOOL g_window_ticking;
static int g_window_holds;
static CFAbsoluteTime g_window_touched;

static BOOL own_is_bundle_path(NSString *path) {
    if (!path.length) return NO;
    return [path hasPrefix:kOwnBundleRoot] ||
        [path hasPrefix:@"/var/containers/Bundle/"];
}

static inline void own_window_touch(void) {
    if (g_window_open) g_window_touched = CFAbsoluteTimeGetCurrent();
}

static dispatch_queue_t own_window_queue(void) {
    static dispatch_queue_t queue;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        queue = dispatch_queue_create("terminus.bundle-window",
                                      DISPATCH_QUEUE_SERIAL);
    });
    return queue;
}

enum {
    WindowCloseIdle,    // after the pause, unless an operation holds it
    WindowCloseSoon,    // now, unless an operation holds it
    WindowCloseNow,     // now (the app is going away)
};

static void own_window_close(int how) {
    pthread_mutex_lock(&g_window_mutex);
    const BOOL due = how == WindowCloseNow || (g_window_holds == 0 &&
        (how == WindowCloseSoon ||
         CFAbsoluteTimeGetCurrent() - g_window_touched >= kOwnWindowIdle));
    if (g_window_open && due) {
        t_own_busy = 1;
        if (terminus_bundle_window(0) == 1 || !terminus_bundle_window_is_open()) {
            g_window_open = NO;
        } else {
            NSLog(@"[Tweak] bundle window did not close, trying again");
            g_window_touched = CFAbsoluteTimeGetCurrent() - kOwnWindowIdle + 0.5;
        }
        t_own_busy = 0;
    }
    const BOOL again = g_window_open;
    if (!again) g_window_ticking = NO;
    pthread_mutex_unlock(&g_window_mutex);
    if (again) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, NSEC_PER_SEC / 4),
                       own_window_queue(), ^{
            own_window_close(WindowCloseIdle);
        });
    }
}

// YES when the window is open on return. `hold` keeps it open until
// own_window_release().
static BOOL own_window_ensure(BOOL hold, BOOL *openedNow) {
    if (openedNow) *openedNow = NO;
    if (!g_own_active || g_window_failed) return NO;
    pthread_mutex_lock(&g_window_mutex);
    if (!g_window_open && !g_window_failed) {
        const int busy = t_own_busy;
        t_own_busy = 1;
        NSLog(@"[Tweak] opening the app bundle write window");
        if (terminus_bundle_window(1) == 1) {
            g_window_open = YES;
            if (openedNow) *openedNow = YES;
        } else {
            g_window_failed = YES;      // not tried again in this launch
            own_report_failure();
        }
        t_own_busy = busy;
    }
    const BOOL open = g_window_open;
    if (open) {
        g_window_touched = CFAbsoluteTimeGetCurrent();
        if (hold) ++g_window_holds;
        if (!g_window_ticking) {
            g_window_ticking = YES;
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, NSEC_PER_SEC / 4),
                           own_window_queue(), ^{
                own_window_close(WindowCloseIdle);
            });
        }
    }
    pthread_mutex_unlock(&g_window_mutex);
    return open;
}

static void own_window_release(void) {
    pthread_mutex_lock(&g_window_mutex);
    if (g_window_holds > 0) --g_window_holds;
    g_window_touched = CFAbsoluteTimeGetCurrent();
    pthread_mutex_unlock(&g_window_mutex);
}

// YES when something changed and the denied call is worth repeating. errno is
// left as the caller saw it otherwise.
static BOOL own_unblock_path(NSString *path, int need) {
    if (!path || !g_own_active || t_own_busy) return NO;
    const int saved = errno;
    t_own_busy = 1;
    BOOL progress = NO;
    // The permission checks below are only meaningful once the sandbox lets
    // the write through.
    if ((need & ~NeedRead) && own_is_bundle_path(path)) {
        (void)own_window_ensure(NO, &progress);
    }
    @autoreleasepool {
        __block NSString *last = nil;
        __block int steps = 0;
        __block BOOL fixed = NO;
        __block uid_t former = 0;
        NSString *(^next)(void) = ^NSString *{
            if (last) {
                struct stat st;
                if (lstat(last.fileSystemRepresentation, &st) != 0 ||
                    st.st_uid != getuid()) {
                    @synchronized (g_own_refused) {
                        [g_own_refused addObject:last];
                    }
                } else {
                    fixed = YES;
                    own_keep_former_owner_access(last, former, &st);
                }
            }
            [last release];
            last = nil;
            if (++steps > 12) return nil;
            last = [own_first_blocker(path, need) retain];
            if (last) {
                struct stat before;
                former = lstat(last.fileSystemRepresentation, &before) == 0 ?
                    before.st_uid : 0;
                NSLog(@"[Tweak] denied on %@ (need %#x): taking %@", path,
                      need, last);
            }
            return last;
        };
        // No kernel session is opened when the first answer is nil.
        int result = terminus_take_ownership_stepwise(next);
        if (last) {
            steps = 12;     // settle the last one only
            (void)next();
        }
        const BOOL nothingToDo = result == 0 && steps == 1;
        if (result < 0) {
            g_own_active = NO;
            own_report_failure();
        }
        // With nothing (left) in the way the call is worth one more try: a
        // chmod of an item that is already ours may have cleared it.
        progress = progress || fixed || nothingToDo;
    }
    t_own_busy = 0;
    if (!progress) errno = saved;
    return progress;
}

static BOOL own_unblock_listing(NSString *path) {
    if (!g_own_active || !path.isAbsolutePath) return NO;
    DIR *dir = (o_opendir ?: opendir)(path.fileSystemRepresentation);
    if (dir) {
        closedir(dir);
        return NO;
    }
    if (errno != EACCES && errno != EPERM) return NO;
    return own_unblock_path(own_absolute(AT_FDCWD,
        path.fileSystemRepresentation), NeedRead);
}

static BOOL own_denied(void) {
    return (errno == EACCES || errno == EPERM) && g_own_active && !t_own_busy;
}

static BOOL own_unblock(const char *path, int need) {
    return own_unblock_path(own_absolute(AT_FDCWD, path), need);
}

static BOOL own_unblock_at(int dirfd, const char *path, int need) {
    return own_unblock_path(own_absolute(dirfd, path), need);
}

// Paste and move begin with -[TGNetworkOperationObject accessOK], a plain
// access(W_OK) on the destination folder that ends the operation with
// "Permission denied" before anything is attempted. w_access() leaves write
// checks alone on purpose, so the way is opened here, where the intent to
// write is certain.
static IMP orig_accessOK;
static BOOL hook_accessOK(id self, SEL _cmd) {
    @autoreleasepool {
        SEL parent = NSSelectorFromString(@"parentUrl");
        SEL local = NSSelectorFromString(@"destIsLocal");
        if ([self respondsToSelector:parent] && [self respondsToSelector:local] &&
            ((BOOL (*)(id, SEL))objc_msgSend)(self, local)) {
            NSURL *url = ((id (*)(id, SEL))objc_msgSend)(self, parent);
            NSString *path = [url isKindOfClass:NSURL.class] ? url.relativePath : nil;
            if (path.length && (o_access ?: access)(path.fileSystemRepresentation, W_OK) != 0 &&
                own_denied()) {
                own_unblock(path.fileSystemRepresentation, NeedWrite);
            }
        }
    }
    return ((BOOL (*)(id, SEL))orig_accessOK)(self, _cmd);
}

static int own_open_need(int flags) {
    int need = (flags & (O_WRONLY | O_RDWR | O_TRUNC | O_APPEND)) ?
        NeedWrite : NeedRead;
    if ((flags & O_ACCMODE) == O_RDWR) need |= NeedRead;
    if (flags & O_CREAT) need |= NeedCreate;
    return need;
}

static int w_open(const char *path, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list list;
        va_start(list, flags);
        mode = (mode_t)va_arg(list, int);
        va_end(list);
    }
    if (flags & (O_WRONLY | O_RDWR | O_CREAT)) own_window_touch();
    int fd = o_open(path, flags, mode);
    if (fd < 0 && own_denied() && own_unblock(path, own_open_need(flags))) {
        fd = o_open(path, flags, mode);
    }
    return fd;
}

static int w_openat(int dirfd, const char *path, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list list;
        va_start(list, flags);
        mode = (mode_t)va_arg(list, int);
        va_end(list);
    }
    if (flags & (O_WRONLY | O_RDWR | O_CREAT)) own_window_touch();
    int fd = o_openat(dirfd, path, flags, mode);
    if (fd < 0 && own_denied() &&
        own_unblock_at(dirfd, path, own_open_need(flags))) {
        fd = o_openat(dirfd, path, flags, mode);
    }
    return fd;
}

static FILE *w_fopen(const char *path, const char *mode) {
    FILE *file = o_fopen(path, mode);
    if (!file && own_denied()) {
        const BOOL reading = mode && mode[0] == 'r' && !strchr(mode, '+');
        if (own_unblock(path, reading ? NeedRead :
                        (NeedWrite | NeedCreate))) file = o_fopen(path, mode);
    }
    return file;
}

static DIR *w_opendir(const char *path) {
    DIR *dir = o_opendir(path);
    if (!dir && own_denied() && own_unblock(path, NeedRead)) {
        dir = o_opendir(path);
    }
    return dir;
}

#define OWN_RETRY_QUIET(call, unblock) \
    do { \
        __typeof__(call) result = (call); \
        if (result != 0 && own_denied() && (unblock)) result = (call); \
        return result; \
    } while (0)
// For calls that modify: they also keep an open bundle window from closing.
#define OWN_RETRY(call, unblock) \
    do { \
        own_window_touch(); \
        OWN_RETRY_QUIET(call, unblock); \
    } while (0)

static int own_entry_need(const char *path) {
    // Moving a directory to another parent rewrites its "..".
    struct stat st;
    return NeedEntry | ((o_lstat ?: lstat)(path, &st) == 0 &&
                        S_ISDIR(st.st_mode) ? NeedWrite : 0);
}

static int w_unlink(const char *p) { OWN_RETRY(o_unlink(p), own_unblock(p, NeedEntry)); }
static int w_unlinkat(int d, const char *p, int f) { OWN_RETRY(o_unlinkat(d, p, f), own_unblock_at(d, p, NeedEntry)); }
static int w_rmdir(const char *p) { OWN_RETRY(o_rmdir(p), own_unblock(p, NeedEntry)); }
static int w_remove(const char *p) { OWN_RETRY(o_remove(p), own_unblock(p, NeedEntry)); }
static int w_mkdir(const char *p, mode_t m) { OWN_RETRY(o_mkdir(p, m), own_unblock(p, NeedEntry)); }
static int w_mkdirat(int d, const char *p, mode_t m) { OWN_RETRY(o_mkdirat(d, p, m), own_unblock_at(d, p, NeedEntry)); }
static int w_mkfifo(const char *p, mode_t m) { OWN_RETRY(o_mkfifo(p, m), own_unblock(p, NeedEntry)); }
static int w_link(const char *a, const char *b) { OWN_RETRY(o_link(a, b), own_unblock(b, NeedEntry)); }
static int w_linkat(int d1, const char *a, int d2, const char *b, int f) { OWN_RETRY(o_linkat(d1, a, d2, b, f), own_unblock_at(d2, b, NeedEntry)); }
static int w_symlink(const char *t, const char *p) { OWN_RETRY(o_symlink(t, p), own_unblock(p, NeedEntry)); }
static int w_symlinkat(const char *t, int d, const char *p) { OWN_RETRY(o_symlinkat(t, d, p), own_unblock_at(d, p, NeedEntry)); }
static int w_chmod(const char *p, mode_t m) { OWN_RETRY(o_chmod(p, m), own_unblock(p, NeedOwn)); }
static int w_fchmodat(int d, const char *p, mode_t m, int f) { OWN_RETRY(o_fchmodat(d, p, m, f), own_unblock_at(d, p, NeedOwn)); }
static int w_lchflags(const char *p, __uint32_t f) { OWN_RETRY(o_lchflags(p, f), own_unblock(p, NeedOwn)); }
static int w_utime(const char *p, const struct utimbuf *t) { OWN_RETRY(o_utime(p, t), own_unblock(p, NeedOwn)); }
static int w_setxattr(const char *p, const char *n, const void *v, size_t s, u_int32_t pos, int o) { OWN_RETRY(o_setxattr(p, n, v, s, pos, o), own_unblock(p, NeedWrite)); }
static int w_stat(const char *p, struct stat *st) { OWN_RETRY_QUIET(o_stat(p, st), own_unblock(p, 0)); }
static int w_lstat(const char *p, struct stat *st) { OWN_RETRY_QUIET(o_lstat(p, st), own_unblock(p, 0)); }
static int w_fstatat(int d, const char *p, struct stat *st, int f) { OWN_RETRY_QUIET(o_fstatat(d, p, st, f), own_unblock_at(d, p, 0)); }
static int w_statfs(const char *p, struct statfs *st) { OWN_RETRY_QUIET(o_statfs(p, st), own_unblock(p, 0)); }
// A write check is often only a badge in a listing, so access() opens the
// way for looking, never for writing.
static int w_access(const char *p, int m) { OWN_RETRY_QUIET(o_access(p, m), own_unblock(p, (m & R_OK) ? NeedRead : 0)); }

// Giving a file to another user is refused for anyone but root even when it
// is ours; the request is then served through the kernel like the rest.
static int own_chown(const char *path, uid_t owner, gid_t group, BOOL follow) {
    int result = follow ? o_chown(path, owner, group) :
        o_lchown(path, owner, group);
    if (result == 0 || !own_denied()) return result;
    const int saved = errno;
    NSString *absolute = own_absolute(AT_FDCWD, path);
    struct stat st;
    if (!absolute || lstat(absolute.fileSystemRepresentation, &st) != 0 ||
        S_ISLNK(st.st_mode) || !own_candidate_allowed(absolute, &st, YES)) {
        errno = saved;
        return result;
    }
    t_own_busy = 1;
    int changed = terminus_set_owner(@[absolute],
        owner == (uid_t)-1 ? st.st_uid : owner, group);
    t_own_busy = 0;
    if (changed > 0) return 0;
    if (changed < 0) {
        g_own_active = NO;
        own_report_failure();
    }
    errno = saved;
    return result;
}
static int w_chown(const char *p, uid_t u, gid_t g) { return own_chown(p, u, g, YES); }
static int w_lchown(const char *p, uid_t u, gid_t g) { return own_chown(p, u, g, NO); }

static ssize_t w_readlink(const char *p, char *b, size_t s) {
    ssize_t result = o_readlink(p, b, s);
    if (result < 0 && own_denied() && own_unblock(p, 0)) {
        result = o_readlink(p, b, s);
    }
    return result;
}

static int w_rename(const char *a, const char *b) {
    int result = o_rename(a, b);
    if (result != 0 && own_denied()) {
        const int need = own_entry_need(a);
        BOOL first = own_unblock(a, need);
        if (own_unblock(b, NeedEntry) || first) result = o_rename(a, b);
    }
    return result;
}

static int w_renamex_np(const char *a, const char *b, unsigned int flags) {
    int result = o_renamex_np(a, b, flags);
    if (result != 0 && own_denied()) {
        const int need = own_entry_need(a);
        BOOL first = own_unblock(a, need);
        if (own_unblock(b, NeedEntry) || first) {
            result = o_renamex_np(a, b, flags);
        }
    }
    return result;
}

typedef struct {
    const char *name;
    void *replacement;
    void **original;
} OwnRebind;

#define OWN_BIND(symbol) {#symbol, (void *)w_##symbol, (void **)&o_##symbol}
static const OwnRebind kOwnRebinds[] = {
    OWN_BIND(open), OWN_BIND(openat), OWN_BIND(fopen), OWN_BIND(opendir),
    OWN_BIND(unlink), OWN_BIND(unlinkat), OWN_BIND(rmdir), OWN_BIND(remove),
    OWN_BIND(rename), OWN_BIND(renamex_np), OWN_BIND(mkdir), OWN_BIND(mkdirat),
    OWN_BIND(mkfifo), OWN_BIND(link), OWN_BIND(linkat), OWN_BIND(symlink),
    OWN_BIND(symlinkat), OWN_BIND(chmod), OWN_BIND(fchmodat), OWN_BIND(chown),
    OWN_BIND(lchown), OWN_BIND(lchflags), OWN_BIND(utime), OWN_BIND(setxattr),
    OWN_BIND(stat), OWN_BIND(lstat), OWN_BIND(fstatat), OWN_BIND(statfs),
    OWN_BIND(access), OWN_BIND(readlink),
};

// Points the image's import slots for the functions above at the wrappers.
static void own_rebind_image(const struct mach_header_64 *header,
                             intptr_t slide) {
    if (!header || header->magic != MH_MAGIC_64) return;
    const struct symtab_command *symtab = NULL;
    const struct dysymtab_command *dysymtab = NULL;
    const struct segment_command_64 *linkedit = NULL;
    const struct load_command *command = (const void *)(header + 1);
    for (uint32_t i = 0; i < header->ncmds; ++i,
         command = (const void *)((const char *)command + command->cmdsize)) {
        if (command->cmd == LC_SYMTAB) symtab = (const void *)command;
        if (command->cmd == LC_DYSYMTAB) dysymtab = (const void *)command;
        if (command->cmd == LC_SEGMENT_64 &&
            strcmp(((const struct segment_command_64 *)command)->segname,
                   SEG_LINKEDIT) == 0) linkedit = (const void *)command;
    }
    if (!symtab || !dysymtab || !linkedit || !dysymtab->nindirectsyms) return;
    const uintptr_t base = (uintptr_t)slide + linkedit->vmaddr - linkedit->fileoff;
    const struct nlist_64 *symbols = (const void *)(base + symtab->symoff);
    const char *strings = (const char *)(base + symtab->stroff);
    const uint32_t *indirect = (const void *)(base + dysymtab->indirectsymoff);
    const size_t bindCount = sizeof(kOwnRebinds) / sizeof(kOwnRebinds[0]);
    command = (const void *)(header + 1);
    for (uint32_t i = 0; i < header->ncmds; ++i,
         command = (const void *)((const char *)command + command->cmdsize)) {
        if (command->cmd != LC_SEGMENT_64) continue;
        const struct segment_command_64 *segment = (const void *)command;
        const struct section_64 *section = (const void *)(segment + 1);
        for (uint32_t j = 0; j < segment->nsects; ++j, ++section) {
            const uint32_t type = section->flags & SECTION_TYPE;
            if (type != S_LAZY_SYMBOL_POINTERS &&
                type != S_NON_LAZY_SYMBOL_POINTERS) continue;
            void **slots = (void **)((uintptr_t)slide + section->addr);
            const uint32_t count = (uint32_t)(section->size / sizeof(void *));
            if (section->reserved1 + count > dysymtab->nindirectsyms) continue;
            for (uint32_t k = 0; k < count; ++k) {
                const uint32_t index = indirect[section->reserved1 + k];
                if (index & (INDIRECT_SYMBOL_ABS | INDIRECT_SYMBOL_LOCAL)) continue;
                if (index >= symtab->nsyms) continue;
                const uint32_t offset = symbols[index].n_un.n_strx;
                if (offset >= symtab->strsize) continue;
                const char *name = strings + offset;
                if (name[0] != '_') continue;
                for (size_t b = 0; b < bindCount; ++b) {
                    if (strcmp(name + 1, kOwnRebinds[b].name) != 0) continue;
                    if (!*kOwnRebinds[b].original) break;
                    vm_address_t page = (vm_address_t)&slots[k] & ~(vm_address_t)(vm_page_size - 1);
                    if (vm_protect(mach_task_self(), page, vm_page_size, false,
                            VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY) != KERN_SUCCESS) break;
                    slots[k] = kOwnRebinds[b].replacement;
                    if (strcmp(segment->segname, "__DATA") != 0) {
                        vm_protect(mach_task_self(), page, vm_page_size, false,
                                   VM_PROT_READ);
                    }
                    ++g_own_rebound;
                    break;
                }
            }
        }
    }
}

static void installDenialHooks(void) {
    if (!terminus_os_supported()) return;
    const size_t bindCount = sizeof(kOwnRebinds) / sizeof(kOwnRebinds[0]);
    for (size_t b = 0; b < bindCount; ++b) {
        *kOwnRebinds[b].original = dlsym(RTLD_DEFAULT, kOwnRebinds[b].name);
    }
    NSString *bundle = NSBundle.mainBundle.bundlePath;
    for (uint32_t i = 0; i < _dyld_image_count(); ++i) {
        const char *name = _dyld_get_image_name(i);
        if (!name) continue;
        NSString *image = @(name);
        // Filza itself and the archive library it ships; not this tweak,
        // whose own file calls must stay as they are.
        if (i != 0 && !([image hasPrefix:bundle] &&
                        [image containsString:@"lib7z.framework"])) continue;
        own_rebind_image((const struct mach_header_64 *)_dyld_get_image_header(i),
                         _dyld_get_image_vmaddr_slide(i));
    }
    NSLog(@"[Tweak] denial hooks: %u import slot(s) rebound", g_own_rebound);
}

#pragma mark - Hook Installation

// Runtime start/stop of the standalone WebDAV server via Darwin notifications,
// so it can be toggled without restarting Filza and without touching Filza's
// own (root-helper-dependent) WebDAV. Post with e.g. `notifyutil -p`:
//   com.filza.fjwebdav.start / com.filza.fjwebdav.stop
static void fjWebDAVDarwinCallback(CFNotificationCenterRef center, void *observer,
                                   CFStringRef name, const void *object,
                                   CFDictionaryRef userInfo) {
    if (CFStringCompare(name, CFSTR("com.filza.fjwebdav.start"), 0) == kCFCompareEqualTo)
        FJWebDAVStart();
    else if (CFStringCompare(name, CFSTR("com.filza.fjwebdav.stop"), 0) == kCFCompareEqualTo)
        FJWebDAVStop();
}

static void installWebDAVToggle(void) {
    CFNotificationCenterRef c = CFNotificationCenterGetDarwinNotifyCenter();
    CFNotificationCenterAddObserver(c, NULL, fjWebDAVDarwinCallback,
        CFSTR("com.filza.fjwebdav.start"), NULL, CFNotificationSuspensionBehaviorDeliverImmediately);
    CFNotificationCenterAddObserver(c, NULL, fjWebDAVDarwinCallback,
        CFSTR("com.filza.fjwebdav.stop"), NULL, CFNotificationSuspensionBehaviorDeliverImmediately);
}

static void installHooks(void) {
    if (!g_chowned_apps) g_chowned_apps = [NSMutableSet new];
    if (!g_chown_queue) g_chown_queue = dispatch_queue_create("com.filza.autochown", DISPATCH_QUEUE_SERIAL);

    Class rfm = NSClassFromString(@"TGRootFileManager");
    if (rfm) {
        Class meta = object_getClass(rfm);
        class_replaceMethod(meta, NSSelectorFromString(@"isRootHelperAvailable"), (IMP)hook_isRootHelperAvailable, "B@:");
        class_replaceMethod(rfm, NSSelectorFromString(@"spawnRootHelper"), (IMP)hook_spawnRootHelper, "i@:");
        class_replaceMethod(rfm, NSSelectorFromString(@"spawnRootHelperIfNeeds"), (IMP)hook_spawnRootHelperIfNeeds, "i@:");
        class_replaceMethod(rfm, NSSelectorFromString(@"respawnRootHelper"), (IMP)hook_respawnRootHelper, "i@:");
        class_replaceMethod(rfm, NSSelectorFromString(@"tryLoadFilzaHelper"), (IMP)hook_tryLoadFilzaHelper, "v@:");
        class_replaceMethod(rfm, NSSelectorFromString(@"createHelperConnectionIfNeeds"), (IMP)hook_createHelperConnectionIfNeeds, "v@:");
        class_replaceMethod(rfm, NSSelectorFromString(@"spawnRoot:args:pid:"), (IMP)hook_spawnRoot_args_pid, "i@:@@^i");
        class_replaceMethod(rfm, NSSelectorFromString(@"sendObjectWithReplySync:"), (IMP)hook_sendObjectWithReplySync, "@@:@");
        class_replaceMethod(rfm, NSSelectorFromString(@"sendObjectWithReplySync:fileDescriptor:"), (IMP)hook_sendObjectWithReplySync_fd, "@@:@^i");
        class_replaceMethod(rfm, NSSelectorFromString(@"sendObjectWithReplySync:fileDescriptor:logintty:"), (IMP)hook_sendObjectWithReplySync_fd_logintty, "@@:@^iB");
        class_replaceMethod(rfm, NSSelectorFromString(@"sendObjectNoReply:"), (IMP)hook_sendObjectNoReply, "v@:@");
        class_replaceMethod(rfm, NSSelectorFromString(@"sendObjectWithReplyAsync:queue:completion:"), (IMP)hook_sendObjectWithReplyAsync, "v@:@@?");

        // Auto-chown .app on first listing of anything inside it.
        Method cod = class_getInstanceMethod(rfm, NSSelectorFromString(@"contentsOfDirectoryAtPath:error:"));
        if (cod) {
            orig_contentsOfDirectory = method_getImplementation(cod);
            method_setImplementation(cod, (IMP)hook_contentsOfDirectory);
        }
    }
    Class zipper = NSClassFromString(@"Zipper");
    if (zipper) {
        Method m;
        m = class_getInstanceMethod(zipper, NSSelectorFromString(@"ZipFiles:toFilePath:currentDirectory:"));
        if (m) { orig_ZipFiles = method_getImplementation(m); method_setImplementation(m, (IMP)hook_ZipFiles); }
        m = class_getInstanceMethod(zipper, NSSelectorFromString(@"unZipFile:toPath:currentDirectory:outMessage:"));
        if (m) { orig_unZipFile = method_getImplementation(m); method_setImplementation(m, (IMP)hook_unZipFile); }
        m = class_getInstanceMethod(zipper, NSSelectorFromString(@"unZipFile:toPath:currentDirectory:withPassword:outMessage:"));
        if (m) { orig_unZipFilePassword = method_getImplementation(m); method_setImplementation(m, (IMP)hook_unZipFilePassword); }
    }

    // The injected load command changes the main binary, which Filza reports
    // as "binary was modified"; that one alert is not shown.
    Class alertCtrl = NSClassFromString(@"TGAlertController");
    if (alertCtrl) {
        Class alertMeta = object_getClass(alertCtrl);
        Method m = class_getClassMethod(alertCtrl, NSSelectorFromString(@"showAlertWithTitle:text:cancelButton:otherButtons:completion:"));
        if (m) {
            orig_showAlert = method_getImplementation(m);
            class_replaceMethod(alertMeta, NSSelectorFromString(@"showAlertWithTitle:text:cancelButton:otherButtons:completion:"),
                (IMP)hook_showAlertWithTitle, "@@:@@@@@");
        }
    }
    // Activation follows Filza's own design: the activation screen is left
    // alone and "device-info" is answered with the real serial and UDID.
    if (rfm) {
        Method info = class_getInstanceMethod(rfm, NSSelectorFromString(@"getDeviceInfo"));
        if (info) method_setImplementation(info, (IMP)hook_getDeviceInfo);
    }

    // Look choice persistence (Filza 5).
    Class preferences = NSClassFromString(@"TGPreferences");
    Method applyLook = preferences ?
        class_getClassMethod(preferences, NSSelectorFromString(@"applyLook:")) : NULL;
    if (applyLook) {
        orig_applyLook = method_getImplementation(applyLook);
        method_setImplementation(applyLook, (IMP)hook_applyLook);
    }
    Class appDelegate = NSClassFromString(@"AppDelegate");
    Method askLook = appDelegate ?
        class_getInstanceMethod(appDelegate, NSSelectorFromString(@"shouldAskForLook")) : NULL;
    if (askLook && applyLook) {
        orig_shouldAskForLook = method_getImplementation(askLook);
        method_setImplementation(askLook, (IMP)hook_shouldAskForLook);
    }

    // Apps Manager fixes
    Class lsWorkspace = NSClassFromString(@"LSApplicationWorkspace");
    if (lsWorkspace) {
        Method m = class_getInstanceMethod(lsWorkspace, NSSelectorFromString(@"allApplications"));
        if (m) { orig_allApplications = method_getImplementation(m); method_setImplementation(m, (IMP)hook_allApplications); }
    }
    Class appItem = NSClassFromString(@"ApplicationItem");
    if (appItem) {
        Method m;
        m = class_getInstanceMethod(appItem, NSSelectorFromString(@"setAppProxy:"));
        if (m) { orig_setAppProxy = method_getImplementation(m); method_setImplementation(m, (IMP)hook_setAppProxy); }
    }
    Class appsVC = NSClassFromString(@"TGApplicationsViewController");
    if (appsVC) {
        Method m = class_getInstanceMethod(appsVC, NSSelectorFromString(@"browserView:didSelectItemAtIndexPath:"));
        if (m) { orig_didSelectItem = method_getImplementation(m); method_setImplementation(m, (IMP)hook_didSelectItem); }
    }

    installOwnershipHooks();
    if (terminus_os_supported()) {
        Method check = class_getInstanceMethod(
            NSClassFromString(@"TGNetworkOperationObject"),
            NSSelectorFromString(@"accessOK"));
        if (check) {
            orig_accessOK = method_getImplementation(check);
            method_setImplementation(check, (IMP)hook_accessOK);
        }
    }
    installDenialHooks();
    installWebDAVToggle();
    NSLog(@"[Tweak] All hooks installed");
}

#pragma mark - Exploit (silent, background)

// Shown only when the sandbox escape fails; a successful run stays silent.
static void presentEscapeAlert(NSString *title, NSString *message, int tries) {
    dispatch_async(dispatch_get_main_queue(), ^{
        UIWindow *window = nil;
        for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
            if (![scene isKindOfClass:[UIWindowScene class]]) continue;
            for (UIWindow *candidate in ((UIWindowScene *)scene).windows) {
                if (candidate.isKeyWindow || !window) window = candidate;
            }
        }
        UIViewController *top = window.rootViewController;
        while (top.presentedViewController) top = top.presentedViewController;
        if (!top) {
            // The first window is not up yet; try again shortly.
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, NSEC_PER_SEC),
                           dispatch_get_main_queue(), ^{
                presentEscapeAlert(title, message, tries);
            });
            return;
        }
        UIAlertController *alert = [UIAlertController
            alertControllerWithTitle:title
                             message:message
                      preferredStyle:UIAlertControllerStyleAlert];
        __block BOOL answered = NO;
        [alert addAction:[UIAlertAction actionWithTitle:@"Copy"
            style:UIAlertActionStyleDefault handler:^(UIAlertAction *action) {
                answered = YES;
                const char *tail = terminus_log_tail();
                UIPasteboard.generalPasteboard.string = (tail && tail[0]) ?
                    [NSString stringWithFormat:@"%@\n--- log ---\n%s",
                        message, tail] : message;
            }]];
        [alert addAction:[UIAlertAction actionWithTitle:@"OK"
            style:UIAlertActionStyleCancel handler:^(UIAlertAction *action) {
                answered = YES;
            }]];
        [top presentViewController:alert animated:YES completion:nil];
        // UIKit drops a presentation that starts while another controller
        // is still appearing or going away (the UI-look chooser, Filza's own
        // startup alerts). Without this the failure stayed invisible.
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC),
                       dispatch_get_main_queue(), ^{
            if (!answered && tries < 5 && !alert.presentingViewController) {
                presentEscapeAlert(title, message, tries + 1);
            }
        });
    });
}

static void presentEscapeFailure(NSString *message) {
    presentEscapeAlert(@"Sandbox escape failed", message, 0);
}

// The first directory listing runs before access is granted and caches its
// error; reload every open file browser once the sandbox is open.
static void reloadFileBrowsers(UIViewController *controller) {
    if (!controller) return;
    SEL reload = NSSelectorFromString(@"doLoadingPage");
    if ([controller isKindOfClass:NSClassFromString(@"TGFileSystemListViewController")] &&
        [controller respondsToSelector:reload]) {
        ((void (*)(id, SEL))objc_msgSend)(controller, reload);
    }
    for (UIViewController *child in controller.childViewControllers) {
        reloadFileBrowsers(child);
    }
    if (controller.presentedViewController) {
        reloadFileBrowsers(controller.presentedViewController);
    }
}

static BOOL runExploit(void) {
    if (terminus_os_supported()) {
        NSLog(@"[Tweak] iOS 27.0-27.2.1: running Terminus...");
        // A run that never returns would otherwise leave empty folders and
        // no message at all.
        __block BOOL finished = NO;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 300 * NSEC_PER_SEC),
                       dispatch_get_main_queue(), ^{
            if (finished) return;
            const char *step = terminus_last_log_line();
            presentEscapeAlert(@"Sandbox escape is still running",
                [NSString stringWithFormat:
                    @"It has not finished after 5 minutes.\nLast step: %s\n"
                    @"Keep the app open. If nothing changes, reboot the "
                    @"device, wait about two minutes after unlocking, then "
                    @"open the app again.", (step && step[0]) ? step : "none"],
                0);
        });
        int tret = terminus_sandbox_escape();
        dispatch_async(dispatch_get_main_queue(), ^{ finished = YES; });
        NSLog(@"[Tweak] terminus_sandbox_escape returned %d", tret);
        if (tret != 0) {
            const char *status = terminus_last_status();
            presentEscapeFailure([NSString stringWithFormat:@"%s\n(code %d)",
                status ?: "no status recorded", tret]);
        }
        return tret == 0;
    }

    NSLog(@"[Tweak] Running kexploit...");
    int kret = kexploit_opa334();
    if (kret != 0) {
        NSLog(@"[Tweak] kexploit failed: %d", kret);
        presentEscapeFailure([NSString stringWithFormat:
            @"Kernel exploit failed (code %d).", kret]);
        return NO;
    }
    g_legacy_krw_ready = YES;

    NSLog(@"[Tweak] kexploit succeeded, escaping sandbox...");
    uint64_t self_proc_addr = proc_self();
    int sret = sandbox_escape(self_proc_addr);
    NSLog(@"[Tweak] sandbox_escape returned %d", sret);
    if (sret != 0) {
        presentEscapeFailure([NSString stringWithFormat:
            @"Sandbox escape failed (code %d).", sret]);
    }

    // For root-owned paths that fail DAC, use apfs_own(path, 501, 501) to
    // flip on-disk ownership to mobile before opening. Example:
    //     if (apfs_own("/var/root/.somefile", 501, 501) == 0) { ... }

    // Auto-chown runs lazily via the contentsOfDirectoryAtPath: hook: the
    // first time Filza lists anything inside /var/containers/Bundle/Application/
    // <UUID>/<Name>.app, apfs_own_tree fires on that .app in the background.
    return sret == 0;
}

// Called once the sandbox is open: closes a window an earlier run left open
// and makes sure none stays open when the app leaves the foreground.
static void own_window_install(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        if (!terminus_os_supported()) return;
        dispatch_async(own_window_queue(), ^{
            if (!terminus_bundle_window_is_open()) return;
            NSLog(@"[Tweak] bundle window left open by an earlier run");
            pthread_mutex_lock(&g_window_mutex);
            g_window_open = YES;
            pthread_mutex_unlock(&g_window_mutex);
            own_window_close(WindowCloseNow);
        });
        // The app switcher only resigns the app before it can be killed.
        for (NSNotificationName name in @[
                 UIApplicationWillResignActiveNotification,
                 UIApplicationDidEnterBackgroundNotification,
                 UIApplicationWillTerminateNotification]) {
            const int how = [name isEqualToString:
                UIApplicationWillResignActiveNotification] ?
                WindowCloseSoon : WindowCloseNow;
            [NSNotificationCenter.defaultCenter addObserverForName:name
                object:nil queue:nil usingBlock:^(NSNotification *note) {
                if (!g_window_open) return;
                UIApplication *app = UIApplication.sharedApplication;
                __block UIBackgroundTaskIdentifier task =
                    [app beginBackgroundTaskWithExpirationHandler:^{
                        [app endBackgroundTask:task];
                        task = UIBackgroundTaskInvalid;
                    }];
                dispatch_async(own_window_queue(), ^{
                    own_window_close(how);
                    dispatch_async(dispatch_get_main_queue(), ^{
                        if (task != UIBackgroundTaskInvalid) {
                            [app endBackgroundTask:task];
                            task = UIBackgroundTaskInvalid;
                        }
                    });
                });
            }];
        }
    });
}

#pragma mark - Ownership self-test (launch argument, development only)

// --own-test=<dir>[,<dir>...] creates and removes a directory inside each
// <dir> through Filza's own file manager and writes what happened to
// Documents/own_test.txt. With --own-dry only the owners are reported.
static void runOwnershipSelfTest(void) {
    NSString *list = nil;
    for (NSString *argument in NSProcessInfo.processInfo.arguments) {
        if ([argument hasPrefix:@"--own-test="]) {
            list = [argument substringFromIndex:11];
        }
    }
    for (NSString *argument in NSProcessInfo.processInfo.arguments) {
        // --own-restore=<path>:<uid>:<gid>[:<octal mode>]
        if (![argument hasPrefix:@"--own-restore="]) continue;
        NSArray<NSString *> *parts = [[argument substringFromIndex:14]
            componentsSeparatedByString:@":"];
        if (parts.count != 3 && parts.count != 4) continue;
        // The kernel-side change lives in memory until the inode is written
        // again, so a plain restore can silently revert. For a regular file:
        // own it, open it for writing, set the mode, hand it back, then
        // rewrite its first byte through the descriptor opened earlier. That
        // write is allowed by the descriptor and stores the inode as it is
        // now. A directory has no such write and is restored in memory only.
        const char *restorePath = parts[0].fileSystemRepresentation;
        struct stat before = {0};
        int durableFD = -1;
        if (lstat(restorePath, &before) == 0 && S_ISREG(before.st_mode)) {
            if (before.st_uid != getuid()) {
                terminus_set_owner(@[parts[0]], getuid(), (gid_t)-1);
            }
            chmod(restorePath, (before.st_mode & 07777) | S_IRUSR | S_IWUSR);
            durableFD = open(restorePath, O_RDWR | O_NOFOLLOW);
        }
        if (parts.count == 4) {
            chmod(restorePath, (mode_t)strtoul(parts[3].UTF8String, NULL, 8));
        }
        int restored = terminus_set_owner(@[parts[0]],
            (uid_t)parts[1].intValue, (gid_t)parts[2].intValue);
        int durable = -1;
        if (durableFD >= 0) {
            char byte = 0;
            if (pread(durableFD, &byte, 1, 0) == 1 &&
                pwrite(durableFD, &byte, 1, 0) == 1) {
                durable = fsync(durableFD);
            }
            close(durableFD);
        }
        struct stat st = {0};
        lstat(parts[0].fileSystemRepresentation, &st);
        [[NSString stringWithFormat:@"restore %@ -> %d, now uid=%u gid=%u mode=%o durable=%d\n",
            parts[0], restored, st.st_uid, st.st_gid, st.st_mode & 07777, durable]
            writeToFile:[NSHomeDirectory() stringByAppendingPathComponent:
                [NSString stringWithFormat:@"Documents/own_restore_%@.txt",
                    parts[0].lastPathComponent]]
             atomically:YES encoding:NSUTF8StringEncoding error:nil];
    }
    if ([NSProcessInfo.processInfo.arguments containsObject:@"--own-reset"]) {
        unlink([NSHomeDirectory() stringByAppendingPathComponent:
            @"Documents/.terminus_own_attempt"].fileSystemRepresentation);
    }
    BOOL dry = [NSProcessInfo.processInfo.arguments containsObject:@"--own-dry"];
    NSMutableString *report = [NSMutableString string];
    id manager = ((id (*)(id, SEL))objc_msgSend)(
        NSClassFromString(@"TGRootFileManager"), NSSelectorFromString(@"sharedManager"));
    for (NSString *directory in list.length ? [list componentsSeparatedByString:@","] : @[]) {
        struct stat st = {0};
        int rc = lstat(directory.fileSystemRepresentation, &st);
        [report appendFormat:@"%@ lstat=%d uid=%u gid=%u mode=%o writable=%d\n",
            directory, rc, st.st_uid, st.st_gid, st.st_mode & 07777,
            access(directory.fileSystemRepresentation, W_OK) == 0];
        if (dry || rc != 0) continue;
        NSString *probe = [directory stringByAppendingPathComponent:@"terminus_own_test"];
        NSError *error = nil;
        BOOL made = [(NSFileManager *)manager createDirectoryAtPath:probe
            withIntermediateDirectories:NO attributes:nil error:&error];
        [report appendFormat:@"  create %@ -> %d %@\n", probe, made,
            error.localizedDescription ?: @""];
        error = nil;
        BOOL removed = made && [(NSFileManager *)manager removeItemAtPath:probe
                                                                    error:&error];
        lstat(directory.fileSystemRepresentation, &st);
        [report appendFormat:@"  remove -> %d %@; now uid=%u gid=%u mode=%o\n",
            removed, error.localizedDescription ?: @"", st.st_uid, st.st_gid,
            st.st_mode & 07777];
    }
    // --own-posix=<path>[,<path>...]: the libc wrappers Filza's imports are
    // rebound to. A directory gets a file created, rewritten and removed
    // inside it; a file is opened for writing.
    for (NSString *argument in NSProcessInfo.processInfo.arguments) {
        if (![argument hasPrefix:@"--own-posix="]) continue;
        [report appendFormat:@"rebound=%u active=%d\n", g_own_rebound, g_own_active];
        for (NSString *target in [[argument substringFromIndex:12]
                 componentsSeparatedByString:@","]) {
            struct stat st = {0};
            int rc = w_lstat(target.fileSystemRepresentation, &st);
            [report appendFormat:@"%@ lstat=%d errno=%d uid=%u gid=%u mode=%o\n",
                target, rc, rc ? errno : 0, st.st_uid, st.st_gid, st.st_mode & 07777];
            if (rc != 0) continue;
            if (S_ISDIR(st.st_mode)) {
                DIR *dir = w_opendir(target.fileSystemRepresentation);
                [report appendFormat:@"  opendir -> %d errno=%d\n", dir != NULL, dir ? 0 : errno];
                if (dir) closedir(dir);
                const char *probe = [target stringByAppendingPathComponent:
                    @"terminus_posix_test"].fileSystemRepresentation;
                int fd = w_open(probe, O_WRONLY | O_CREAT | O_TRUNC, 0644);
                [report appendFormat:@"  create -> %d errno=%d\n", fd >= 0, fd >= 0 ? 0 : errno];
                if (fd >= 0) close(fd);
                int gone = fd >= 0 ? w_unlink(probe) : -1;
                [report appendFormat:@"  unlink -> %d\n", gone];
            } else {
                int fd = w_open(target.fileSystemRepresentation, O_WRONLY | O_APPEND);
                [report appendFormat:@"  open for write -> %d errno=%d\n", fd >= 0, fd >= 0 ? 0 : errno];
                if (fd >= 0) close(fd);
            }
            lstat(target.fileSystemRepresentation, &st);
            [report appendFormat:@"  now uid=%u gid=%u mode=%o\n", st.st_uid,
                st.st_gid, st.st_mode & 07777];
        }
    }
    // --own-read=<file>[,<file>...]: open for reading only.
    for (NSString *argument in NSProcessInfo.processInfo.arguments) {
        if (![argument hasPrefix:@"--own-read="]) continue;
        for (NSString *target in [[argument substringFromIndex:11]
                 componentsSeparatedByString:@","]) {
            struct stat st = {0};
            int rc = w_lstat(target.fileSystemRepresentation, &st);
            [report appendFormat:@"%@ lstat=%d errno=%d uid=%u gid=%u mode=%o\n",
                target, rc, rc ? errno : 0, st.st_uid, st.st_gid, st.st_mode & 07777];
            if (rc != 0) continue;
            int fd = w_open(target.fileSystemRepresentation, O_RDONLY);
            char byte = 0;
            ssize_t got = fd >= 0 ? read(fd, &byte, 1) : -1;
            [report appendFormat:@"  open for read -> %d errno=%d read=%zd\n",
                fd >= 0, fd >= 0 ? 0 : errno, got];
            if (fd >= 0) close(fd);
            lstat(target.fileSystemRepresentation, &st);
            [report appendFormat:@"  now uid=%u gid=%u mode=%o\n", st.st_uid,
                st.st_gid, st.st_mode & 07777];
        }
    }
    // --own-why=<path>[,<path>...]: what the denial looks like, nothing changed.
    for (NSString *argument in NSProcessInfo.processInfo.arguments) {
        if (![argument hasPrefix:@"--own-why="]) continue;
        for (NSString *target in [[argument substringFromIndex:10]
                 componentsSeparatedByString:@","]) {
            const char *fs = target.fileSystemRepresentation;
            struct stat st = {0};
            int rc = lstat(fs, &st);
            [report appendFormat:@"%@ lstat=%d errno=%d uid=%u gid=%u mode=%o flags=%#x\n",
                target, rc, rc ? errno : 0, st.st_uid, st.st_gid,
                st.st_mode & 07777, st.st_flags];
            int r = access(fs, R_OK), re = errno;
            int w = access(fs, W_OK), we = errno;
            int x = access(fs, X_OK), xe = errno;
            [report appendFormat:@"  access r=%d(%d) w=%d(%d) x=%d(%d)\n",
                r, r ? re : 0, w, w ? we : 0, x, x ? xe : 0];
            struct statfs volume = {0};
            int sf = statfs(fs, &volume);
            [report appendFormat:@"  statfs=%d flags=%#x on %s\n", sf,
                volume.f_flags, volume.f_mntonname];
            if (rc == 0 && S_ISDIR(st.st_mode)) {
                NSArray *names = [NSFileManager.defaultManager
                    contentsOfDirectoryAtPath:target error:nil];
                [report appendFormat:@"  %lu entries: %@\n",
                    (unsigned long)names.count,
                    [[names subarrayWithRange:NSMakeRange(0, MIN(names.count, 6))]
                        componentsJoinedByString:@" | "]];
                const char *probe = [target stringByAppendingPathComponent:
                    @"terminus_why_test"].fileSystemRepresentation;
                int fd = open(probe, O_WRONLY | O_CREAT | O_EXCL, 0644);
                [report appendFormat:@"  plain create -> %d errno=%d\n", fd >= 0,
                    fd >= 0 ? 0 : errno];
                if (fd >= 0) { close(fd); unlink(probe); }
            } else if (rc == 0) {
                int fd = open(fs, O_WRONLY | O_APPEND);
                [report appendFormat:@"  plain open for write -> %d errno=%d\n",
                    fd >= 0, fd >= 0 ? 0 : errno];
                if (fd >= 0) close(fd);
            }
            NSString *absolute = own_absolute(AT_FDCWD, fs);
            [report appendFormat:@"  absolute=%@ blocker(write)=%@ blocker(entry)=%@ allowed=%d\n",
                absolute, own_first_blocker(absolute, NeedWrite),
                own_first_blocker([absolute stringByAppendingPathComponent:@"x"],
                                  NeedCreate),
                own_candidate_allowed(absolute, &st, YES)];
        }
    }
    // --bundle-test=<directory inside an app bundle>: create, rewrite and
    // remove a file there through the rebound libc calls, then copy a file
    // in and remove it through Filza's file manager, then wait for the
    // window to close.
    for (NSString *argument in NSProcessInfo.processInfo.arguments) {
        if (![argument hasPrefix:@"--bundle-test="]) continue;
        NSString *folder = [argument substringFromIndex:14];
        const char *probe = [folder stringByAppendingPathComponent:
            @"terminus_bundle_test"].fileSystemRepresentation;
        CFAbsoluteTime began = CFAbsoluteTimeGetCurrent();
        int fd = w_open(probe, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        ssize_t wrote = fd >= 0 ? write(fd, "terminus", 8) : -1;
        [report appendFormat:@"bundle create -> %d errno=%d wrote=%zd (%.0f ms) window=%d\n",
            fd >= 0, fd >= 0 ? 0 : errno, wrote,
            (CFAbsoluteTimeGetCurrent() - began) * 1000, g_window_open];
        if (fd >= 0) close(fd);
        fd = w_open(probe, O_WRONLY | O_APPEND);
        [report appendFormat:@"bundle reopen for write -> %d errno=%d\n",
            fd >= 0, fd >= 0 ? 0 : errno];
        if (fd >= 0) close(fd);
        int gone = w_unlink(probe);
        [report appendFormat:@"bundle unlink -> %d errno=%d\n", gone,
            gone ? errno : 0];
        sleep(4);
        [report appendFormat:@"after 4 s: window=%d kernel says open=%d\n",
            g_window_open, terminus_bundle_window_is_open()];
        NSString *source = [NSHomeDirectory()
            stringByAppendingPathComponent:@"Documents/own_test.txt"];
        NSString *pasted = [folder
            stringByAppendingPathComponent:@"terminus_paste_test.txt"];
        NSError *error = nil;
        began = CFAbsoluteTimeGetCurrent();
        BOOL copied = [(NSFileManager *)manager copyItemAtPath:source
                                                        toPath:pasted
                                                         error:&error];
        [report appendFormat:@"manager copy -> %d %@ (%.0f ms) window=%d\n",
            copied, error.localizedDescription ?: @"",
            (CFAbsoluteTimeGetCurrent() - began) * 1000, g_window_open];
        error = nil;
        BOOL removed = [(NSFileManager *)manager removeItemAtPath:pasted
                                                            error:&error];
        [report appendFormat:@"manager remove -> %d %@\n", removed,
            error.localizedDescription ?: @""];
        sleep(4);
        [report appendFormat:@"after 4 s: window=%d kernel says open=%d\n",
            g_window_open, terminus_bundle_window_is_open()];
    }
    // --paste-test=<directory>: paste a file in and move it back out the
    // way the file browser does, through TGLocalFileManager.
    for (NSString *argument in NSProcessInfo.processInfo.arguments) {
        if (![argument hasPrefix:@"--paste-test="]) continue;
        NSString *folder = [argument substringFromIndex:13];
        NSString *documents = [NSHomeDirectory()
            stringByAppendingPathComponent:@"Documents"];
        NSString *source = [documents
            stringByAppendingPathComponent:@"terminus_paste_src.txt"];
        [@"terminus paste test\n" writeToFile:source atomically:YES
            encoding:NSUTF8StringEncoding error:nil];
        NSString *pasted = [folder
            stringByAppendingPathComponent:@"terminus_paste_src.txt"];
        NSString *back = [documents
            stringByAppendingPathComponent:@"terminus_paste_back.txt"];
        unlink(back.fileSystemRepresentation);
        id local = ((id (*)(id, SEL))objc_msgSend)(
            (id)NSClassFromString(@"TGLocalFileManager"),
            NSSelectorFromString(@"sharedInstance"));
        NSArray *steps = @[
            @[@"copyFileAtURL:toURL:progressBlock:completionBlock:", source, pasted],
            @[@"moveFileAtURL:toURL:progressBlock:completionBlock:", pasted, back],
        ];
        {
            // What the browser checks first.
            id rfm = ((id (*)(id, SEL))objc_msgSend)(
                (id)NSClassFromString(@"TGRootFileManager"),
                NSSelectorFromString(@"sharedManager"));
            int before = ((int (*)(id, SEL, id, int))objc_msgSend)(
                rfm, NSSelectorFromString(@"access:mode:"), folder, W_OK);
            int beforeErrno = before ? errno : 0;
            id operation = [NSClassFromString(@"TGNetworkCopyOperationObject") new];
            ((void (*)(id, SEL, id))objc_msgSend)(operation,
                NSSelectorFromString(@"setParentUrl:"),
                [NSURL fileURLWithPath:folder]);
            ((void (*)(id, SEL, id))objc_msgSend)(operation,
                NSSelectorFromString(@"setFromUrl:"),
                [NSURL fileURLWithPath:source]);
            BOOL ok = ((BOOL (*)(id, SEL))objc_msgSend)(operation,
                NSSelectorFromString(@"accessOK"));
            [report appendFormat:@"access W_OK before -> %d errno=%d; accessOK -> %d window=%d\n",
                before, beforeErrno, ok, g_window_open];
        }
        for (NSArray *step in steps) {
            __block BOOL done = NO;
            __block NSString *outcome = @"";
            CFAbsoluteTime began = CFAbsoluteTimeGetCurrent();
            ((void (*)(id, SEL, id, id, id, id))objc_msgSend)(
                local, NSSelectorFromString(step[0]),
                [NSURL fileURLWithPath:step[1]], [NSURL fileURLWithPath:step[2]],
                ^(id a, float b, id c) {},
                ^(void *result, NSError *error, void *extra) {
                    outcome = [[NSString alloc] initWithFormat:
                        @"result=%p error=%@", result, error];
                    done = YES;
                });
            while (!done && CFAbsoluteTimeGetCurrent() - began < 20) {
                if (NSThread.isMainThread) {
                    [NSRunLoop.currentRunLoop runUntilDate:
                        [NSDate dateWithTimeIntervalSinceNow:0.05]];
                } else {
                    usleep(50000);
                }
            }
            struct stat st;
            [report appendFormat:@"%@ -> done=%d %@ dest exists=%d (%.0f ms) window=%d main=%d\n",
                step[0], done, outcome,
                lstat([step[2] fileSystemRepresentation], &st) == 0,
                (CFAbsoluteTimeGetCurrent() - began) * 1000, g_window_open,
                NSThread.isMainThread];
        }
        sleep(3);
        [report appendFormat:@"after 3 s: window=%d kernel says open=%d\n",
            g_window_open, terminus_bundle_window_is_open()];
    }
    // --bundle-stuck: open the window and die, as a crash would.
    // --bundle-check: report whether a window is open a few seconds in.
    if ([NSProcessInfo.processInfo.arguments containsObject:@"--bundle-stuck"]) {
        BOOL opened = own_window_ensure(YES, NULL);
        [[NSString stringWithFormat:@"stuck: opened=%d kernel says open=%d\n",
            opened, terminus_bundle_window_is_open()]
            writeToFile:[NSHomeDirectory() stringByAppendingPathComponent:
                @"Documents/own_stuck.txt"]
             atomically:YES encoding:NSUTF8StringEncoding error:nil];
        _exit(0);
    }
    if ([NSProcessInfo.processInfo.arguments containsObject:@"--bundle-check"]) {
        [report appendFormat:@"at launch: kernel says open=%d\n",
            terminus_bundle_window_is_open()];
        sleep(5);
        [report appendFormat:@"5 s later: kernel says open=%d window=%d\n",
            terminus_bundle_window_is_open(), g_window_open];
    }
    const char *tail = terminus_log_tail();
    [report appendFormat:@"--- log ---\n%s\n", tail ?: ""];
    [report writeToFile:[NSHomeDirectory()
        stringByAppendingPathComponent:@"Documents/own_test.txt"]
             atomically:YES encoding:NSUTF8StringEncoding error:nil];
}

#pragma mark - Entry Point

__attribute__((constructor)) void TweakInit(void) {
    installHooks();

    // Check if sandbox is already escaped
    int fd = open("/var/mobile/.sbx_check", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) {
        close(fd); unlink("/var/mobile/.sbx_check");
        NSLog(@"[Tweak] Sandbox already escaped");
        FJWebDAVMaybeAutostart();
        return;
    }

    // iOS 27.0-27.2.1: tokens issued earlier in this boot open the sandbox
    // again without touching the kernel.
    if (terminus_os_supported() && terminus_consume_cached_tokens()) {
        NSLog(@"[Tweak] Sandbox escaped with cached Terminus tokens");
        g_own_active = YES;
        own_window_install();
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            runOwnershipSelfTest();
        });
        FJWebDAVMaybeAutostart();
        return;
    }

    // Run exploit AFTER app finishes launching (UIKit must be ready for offsets_init
    // which uses UIDevice.currentDevice.systemVersion)
    [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationDidFinishLaunchingNotification
        object:nil queue:nil usingBlock:^(NSNotification *note) {
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            if (!runExploit()) return;
            g_own_active = terminus_os_supported();
            own_window_install();
            runOwnershipSelfTest();
            FJWebDAVMaybeAutostart();
            dispatch_async(dispatch_get_main_queue(), ^{
                for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
                    if (![scene isKindOfClass:UIWindowScene.class]) continue;
                    for (UIWindow *window in ((UIWindowScene *)scene).windows) {
                        reloadFileBrowsers(window.rootViewController);
                    }
                }
            });
        });
    }];
}
