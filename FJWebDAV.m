// FJWebDAV.m  — standalone in-process WebDAV server for FilzaJailed27.
// Built with ARC (see Makefile per-file flag). Uses BSD sockets + POSIX file
// I/O so file operations run in-process, through the access the tweak already
// holds; no dependency on Filza's root helper or secure settings.
//
// Hardening vs. the JBJFLab reference this is adapted from:
//   * authentication is mandatory; empty username/password refuses to start
//     (no "empty username => accept everything" path),
//   * credentials compared in constant time,
//   * no shell/exec/terminal endpoints — WebDAV methods only,
//   * symlink-aware traversal guard keeps requests inside the configured root,
//   * GET streams files in fixed-size chunks instead of mapping whole files.

#import "FJWebDAV.h"

#import <arpa/inet.h>
#import <netinet/in.h>
#import <netinet/tcp.h>
#import <sys/socket.h>
#import <sys/stat.h>
#import <sys/types.h>
#import <fcntl.h>
#import <unistd.h>
#import <errno.h>
#import <pthread.h>
#import <stdlib.h>
#import <string.h>
#import <time.h>
#import <UIKit/UIKit.h>
#import <ifaddrs.h>
#import <net/if.h>

#pragma mark - Globals / configuration

static int              gListenFD   = -1;
static volatile BOOL    gRunning    = NO;
static pthread_t        gAcceptTid;
static dispatch_queue_t gConnQueue;          // concurrent, per-connection work

static NSString *gRootPath   = @"/";
static NSString *gUsername   = nil;          // required, non-empty
static NSString *gPassword   = nil;          // required, non-empty
static NSInteger gPort       = 8080;
static BOOL      gLoopback   = NO;

static NSMutableDictionary<NSString *, NSString *> *gLocks; // token -> fs path
static NSLock *gLocksLock;

#define FJ_HDR_MAX   (64 * 1024)             // header block cap
#define FJ_CHUNK     (128 * 1024)            // GET streaming chunk
#define FJ_PUT_CHUNK (128 * 1024)

#pragma mark - Small helpers

static BOOL fj_sendAll(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = send(fd, p + off, len - off, 0);
        if (n > 0) { off += (size_t)n; continue; }
        if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        return NO;
    }
    return YES;
}

static BOOL fj_sendString(int fd, NSString *s) {
    NSData *d = [s dataUsingEncoding:NSUTF8StringEncoding];
    return fj_sendAll(fd, d.bytes, d.length);
}

// Constant-time comparison of two UTF-8 strings.
static BOOL fj_ctEqual(NSString *a, NSString *b) {
    if (a == nil || b == nil) return NO;
    NSData *da = [a dataUsingEncoding:NSUTF8StringEncoding];
    NSData *db = [b dataUsingEncoding:NSUTF8StringEncoding];
    NSUInteger la = da.length, lb = db.length;
    const uint8_t *pa = da.bytes, *pb = db.bytes;
    uint8_t diff = (uint8_t)(la ^ lb);
    NSUInteger n = la > lb ? la : lb;
    for (NSUInteger i = 0; i < n; i++) {
        uint8_t ca = i < la ? pa[i] : 0;
        uint8_t cb = i < lb ? pb[i] : 0;
        diff |= (uint8_t)(ca ^ cb);
    }
    return diff == 0;
}

static NSString *fj_httpDate(time_t t) {
    struct tm tmv;
    gmtime_r(&t, &tmv);
    char buf[64];
    // RFC 1123, fixed C locale names.
    static const char *wd[] = {"Sun","Mon","Tue","Wed","Thu","Fri","Sat"};
    static const char *mo[] = {"Jan","Feb","Mar","Apr","May","Jun",
                               "Jul","Aug","Sep","Oct","Nov","Dec"};
    snprintf(buf, sizeof(buf), "%s, %02d %s %04d %02d:%02d:%02d GMT",
             wd[tmv.tm_wday], tmv.tm_mday, mo[tmv.tm_mon], tmv.tm_year + 1900,
             tmv.tm_hour, tmv.tm_min, tmv.tm_sec);
    return @(buf);
}

static NSString *fj_iso8601(time_t t) {
    struct tm tmv;
    gmtime_r(&t, &tmv);
    char buf[32];
    snprintf(buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02dZ",
             tmv.tm_year + 1900, tmv.tm_mon + 1, tmv.tm_mday,
             tmv.tm_hour, tmv.tm_min, tmv.tm_sec);
    return @(buf);
}

static NSString *fj_xmlEscape(NSString *s) {
    NSMutableString *m = [s mutableCopy];
    [m replaceOccurrencesOfString:@"&" withString:@"&amp;"  options:0 range:NSMakeRange(0, m.length)];
    [m replaceOccurrencesOfString:@"<" withString:@"&lt;"   options:0 range:NSMakeRange(0, m.length)];
    [m replaceOccurrencesOfString:@">" withString:@"&gt;"   options:0 range:NSMakeRange(0, m.length)];
    [m replaceOccurrencesOfString:@"\"" withString:@"&quot;" options:0 range:NSMakeRange(0, m.length)];
    return m;
}

// Percent-decode a path (keeps UTF-8). '+' is NOT treated as space in paths.
static NSString *fj_percentDecode(NSString *in) {
    NSData *src = [in dataUsingEncoding:NSUTF8StringEncoding];
    const uint8_t *b = src.bytes;
    NSUInteger n = src.length;
    NSMutableData *out = [NSMutableData dataWithCapacity:n];
    for (NSUInteger i = 0; i < n; i++) {
        if (b[i] == '%' && i + 2 < n) {
            int hi = b[i+1], lo = b[i+2];
            int h = (hi>='0'&&hi<='9')?hi-'0':(hi>='a'&&hi<='f')?hi-'a'+10:(hi>='A'&&hi<='F')?hi-'A'+10:-1;
            int l = (lo>='0'&&lo<='9')?lo-'0':(lo>='a'&&lo<='f')?lo-'a'+10:(lo>='A'&&lo<='F')?lo-'A'+10:-1;
            if (h >= 0 && l >= 0) { uint8_t c = (uint8_t)((h<<4)|l); [out appendBytes:&c length:1]; i += 2; continue; }
        }
        [out appendBytes:&b[i] length:1];
    }
    NSString *s = [[NSString alloc] initWithData:out encoding:NSUTF8StringEncoding];
    return s ?: in;
}

static NSString *fj_contentType(NSString *path) {
    NSString *e = path.pathExtension.lowercaseString;
    static NSDictionary *map;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        map = @{ @"txt":@"text/plain; charset=utf-8", @"html":@"text/html; charset=utf-8",
                 @"htm":@"text/html; charset=utf-8", @"xml":@"application/xml",
                 @"json":@"application/json", @"js":@"application/javascript",
                 @"css":@"text/css", @"png":@"image/png", @"jpg":@"image/jpeg",
                 @"jpeg":@"image/jpeg", @"gif":@"image/gif", @"pdf":@"application/pdf",
                 @"plist":@"application/x-plist", @"zip":@"application/zip",
                 @"ipa":@"application/octet-stream", @"deb":@"application/x-debian-package",
                 @"mp4":@"video/mp4", @"mov":@"video/quicktime" };
    });
    return map[e] ?: @"application/octet-stream";
}

#pragma mark - Path resolution + traversal guard

// Normalize a decoded URL path into components with "." dropped and ".." popped
// (never above the stack root), then join onto gRootPath.
static NSString *fj_mapPath(NSString *rawPathNoQuery) {
    NSString *decoded = fj_percentDecode(rawPathNoQuery);
    if (![decoded hasPrefix:@"/"]) return nil;
    NSArray *parts = [decoded componentsSeparatedByString:@"/"];
    NSMutableArray *stack = [NSMutableArray array];
    for (NSString *c in parts) {
        if (c.length == 0 || [c isEqualToString:@"."]) continue;
        if ([c isEqualToString:@".."]) { if (stack.count) [stack removeLastObject]; continue; }
        [stack addObject:c];
    }
    NSString *rel = [stack componentsJoinedByString:@"/"];
    if ([gRootPath isEqualToString:@"/"])
        return [@"/" stringByAppendingString:rel];
    if (rel.length == 0) return gRootPath;
    return [gRootPath stringByAppendingPathComponent:rel];
}

// Canonicalize and confirm the path stays inside gRootPath. For creation the
// target may not exist yet, so its parent directory is canonicalized instead.
// When gRootPath is "/", every path is in-root and only symlink escape to the
// same "/" is possible, which is still "/", so the check is a no-op there.
static BOOL fj_withinRoot(NSString *fsPath, BOOL forCreation) {
    if ([gRootPath isEqualToString:@"/"]) return YES;

    char rootC[PATH_MAX];
    if (!realpath(gRootPath.fileSystemRepresentation, rootC)) return NO;
    NSString *canonRoot = @(rootC);

    char tgtC[PATH_MAX];
    NSString *canonTarget = nil;
    if (realpath(fsPath.fileSystemRepresentation, tgtC)) {
        canonTarget = @(tgtC);
    } else if (forCreation) {
        NSString *parent = fsPath.stringByDeletingLastPathComponent;
        char parC[PATH_MAX];
        if (!realpath(parent.fileSystemRepresentation, parC)) return NO;
        canonTarget = [@(parC) stringByAppendingPathComponent:fsPath.lastPathComponent];
    } else {
        return NO;
    }
    NSString *prefix = [canonRoot hasSuffix:@"/"] ? canonRoot : [canonRoot stringByAppendingString:@"/"];
    return [canonTarget isEqualToString:canonRoot] || [canonTarget hasPrefix:prefix];
}

// Resolve a Destination header (full URL or absolute path) to an fs path.
static NSString *fj_mapDestination(NSString *dest) {
    if (dest.length == 0) return nil;
    NSString *path = dest;
    NSRange scheme = [dest rangeOfString:@"://"];
    if (scheme.location != NSNotFound) {
        NSUInteger after = scheme.location + scheme.length;
        NSRange slash = [dest rangeOfString:@"/" options:0 range:NSMakeRange(after, dest.length - after)];
        path = slash.location == NSNotFound ? @"/" : [dest substringFromIndex:slash.location];
    }
    NSRange q = [path rangeOfString:@"?"];
    if (q.location != NSNotFound) path = [path substringToIndex:q.location];
    return fj_mapPath(path);
}

#pragma mark - Response helpers

static NSString *fj_statusText(int code) {
    switch (code) {
        case 200: return @"OK";              case 201: return @"Created";
        case 204: return @"No Content";      case 206: return @"Partial Content";
        case 207: return @"Multi-Status";    case 301: return @"Moved Permanently";
        case 400: return @"Bad Request";     case 401: return @"Unauthorized";
        case 403: return @"Forbidden";       case 404: return @"Not Found";
        case 405: return @"Method Not Allowed"; case 409: return @"Conflict";
        case 412: return @"Precondition Failed"; case 415: return @"Unsupported Media Type";
        case 416: return @"Range Not Satisfiable"; case 423: return @"Locked";
        case 500: return @"Internal Server Error"; case 501: return @"Not Implemented";
        case 507: return @"Insufficient Storage"; default: return @"OK";
    }
}

static void fj_sendResponse(int fd, int code, NSDictionary *headers, NSData *body) {
    NSMutableString *h = [NSMutableString stringWithFormat:@"HTTP/1.1 %d %@\r\n", code, fj_statusText(code)];
    [h appendString:@"Server: FilzaJailed-WebDAV\r\n"];
    [h appendString:@"Connection: close\r\n"];
    [h appendFormat:@"Date: %@\r\n", fj_httpDate(time(NULL))];
    for (NSString *k in headers) [h appendFormat:@"%@: %@\r\n", k, headers[k]];
    [h appendFormat:@"Content-Length: %lu\r\n\r\n", (unsigned long)body.length];
    fj_sendString(fd, h);
    if (body.length) fj_sendAll(fd, body.bytes, body.length);
}

static void fj_sendStatus(int fd, int code, NSString *extra) {
    NSString *msg = [NSString stringWithFormat:@"%d %@", code, fj_statusText(code)];
    NSMutableDictionary *hdr = [NSMutableDictionary dictionaryWithObject:@"text/plain; charset=utf-8" forKey:@"Content-Type"];
    if (extra) hdr[@"Lock-Token"] = extra;
    fj_sendResponse(fd, code, hdr, [msg dataUsingEncoding:NSUTF8StringEncoding]);
}

static void fj_send401(int fd) {
    fj_sendResponse(fd, 401,
        @{ @"WWW-Authenticate": @"Basic realm=\"FilzaJailed WebDAV\"",
           @"Content-Type": @"text/plain; charset=utf-8" },
        [@"401 Unauthorized" dataUsingEncoding:NSUTF8StringEncoding]);
}

#pragma mark - PROPFIND

static void fj_appendPropResponse(NSMutableString *xml, NSString *href, NSString *fsPath) {
    struct stat st;
    if (lstat(fsPath.fileSystemRepresentation, &st) != 0) return;
    BOOL isDir = S_ISDIR(st.st_mode);

    [xml appendString:@"<D:response>"];
    [xml appendFormat:@"<D:href>%@</D:href>", fj_xmlEscape(href)];
    [xml appendString:@"<D:propstat><D:prop>"];
    [xml appendFormat:@"<D:displayname>%@</D:displayname>",
        fj_xmlEscape(fsPath.lastPathComponent ?: @"/")];
    [xml appendFormat:@"<D:getlastmodified>%@</D:getlastmodified>", fj_httpDate(st.st_mtime)];
    [xml appendFormat:@"<D:creationdate>%@</D:creationdate>", fj_iso8601(st.st_ctime)];
    if (isDir) {
        [xml appendString:@"<D:resourcetype><D:collection/></D:resourcetype>"];
    } else {
        [xml appendString:@"<D:resourcetype/>"];
        [xml appendFormat:@"<D:getcontentlength>%lld</D:getcontentlength>", (long long)st.st_size];
        [xml appendFormat:@"<D:getcontenttype>%@</D:getcontenttype>", fj_contentType(fsPath)];
    }
    [xml appendFormat:@"<D:getetag>\"%llx-%llx-%llx\"</D:getetag>",
        (unsigned long long)st.st_ino, (unsigned long long)st.st_size,
        (unsigned long long)st.st_mtime];
    [xml appendString:@"<D:supportedlock>"
        "<D:lockentry><D:lockscope><D:exclusive/></D:lockscope>"
        "<D:locktype><D:write/></D:locktype></D:lockentry></D:supportedlock>"];
    [xml appendString:@"<D:lockdiscovery/>"];
    [xml appendString:@"</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat>"];
    [xml appendString:@"</D:response>"];
}

static void fj_handlePropfind(int fd, NSString *rawPath, NSString *fsPath, NSString *depthHdr) {
    struct stat st;
    if (lstat(fsPath.fileSystemRepresentation, &st) != 0) { fj_sendStatus(fd, 404, nil); return; }

    int depth = 1;                       // default per RFC 4918
    if ([depthHdr isEqualToString:@"0"]) depth = 0;

    NSMutableString *xml = [NSMutableString stringWithString:
        @"<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:multistatus xmlns:D=\"DAV:\">"];

    NSString *base = rawPath;
    fj_appendPropResponse(xml, base, fsPath);

    if (S_ISDIR(st.st_mode) && depth >= 1) {
        NSError *e = nil;
        NSArray *kids = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:fsPath error:&e];
        NSString *hrefBase = [base hasSuffix:@"/"] ? base : [base stringByAppendingString:@"/"];
        for (NSString *name in kids) {
            NSString *childFs = [fsPath stringByAppendingPathComponent:name];
            struct stat cst;
            NSString *childHref = [hrefBase stringByAppendingString:name];
            if (lstat(childFs.fileSystemRepresentation, &cst) == 0 && S_ISDIR(cst.st_mode))
                childHref = [childHref stringByAppendingString:@"/"];
            fj_appendPropResponse(xml, childHref, childFs);
        }
    }
    [xml appendString:@"</D:multistatus>"];
    fj_sendResponse(fd, 207,
        @{ @"Content-Type": @"application/xml; charset=utf-8" },
        [xml dataUsingEncoding:NSUTF8StringEncoding]);
}

#pragma mark - GET / HEAD

static void fj_handleGet(int fd, NSString *fsPath, NSString *rangeHdr, BOOL headOnly) {
    struct stat st;
    if (lstat(fsPath.fileSystemRepresentation, &st) != 0) { fj_sendStatus(fd, 404, nil); return; }
    if (S_ISDIR(st.st_mode)) { fj_sendStatus(fd, 405, nil); return; }

    int f = open(fsPath.fileSystemRepresentation, O_RDONLY);
    if (f < 0) { fj_sendStatus(fd, 403, nil); return; }

    off_t total = st.st_size, start = 0, end = total - 1;
    BOOL partial = NO;
    if (rangeHdr && [rangeHdr hasPrefix:@"bytes="]) {
        NSString *spec = [rangeHdr substringFromIndex:6];
        NSArray *se = [spec componentsSeparatedByString:@"-"];
        if (se.count == 2) {
            NSString *a = se[0], *b = se[1];
            if (a.length == 0 && b.length > 0) {            // suffix range
                off_t n = (off_t)[b longLongValue];
                if (n > total) n = total;
                start = total - n; end = total - 1; partial = YES;
            } else if (a.length > 0) {
                start = (off_t)[a longLongValue];
                end = b.length ? (off_t)[b longLongValue] : total - 1;
                partial = YES;
            }
        }
        if (partial && (start < 0 || start >= total || end < start)) {
            close(f);
            fj_sendResponse(fd, 416,
                @{ @"Content-Range": [NSString stringWithFormat:@"bytes */%lld", (long long)total] }, nil);
            return;
        }
        if (end > total - 1) end = total - 1;
    }

    off_t len = partial ? (end - start + 1) : total;
    NSMutableString *h = [NSMutableString stringWithFormat:@"HTTP/1.1 %d %@\r\n",
        partial ? 206 : 200, fj_statusText(partial ? 206 : 200)];
    [h appendString:@"Server: FilzaJailed-WebDAV\r\nConnection: close\r\nAccept-Ranges: bytes\r\n"];
    [h appendFormat:@"Date: %@\r\n", fj_httpDate(time(NULL))];
    [h appendFormat:@"Last-Modified: %@\r\n", fj_httpDate(st.st_mtime)];
    [h appendFormat:@"Content-Type: %@\r\n", fj_contentType(fsPath)];
    [h appendFormat:@"Content-Length: %lld\r\n", (long long)len];
    if (partial)
        [h appendFormat:@"Content-Range: bytes %lld-%lld/%lld\r\n",
            (long long)start, (long long)end, (long long)total];
    [h appendString:@"\r\n"];
    if (!fj_sendString(fd, h) || headOnly) { close(f); return; }

    if (start) lseek(f, start, SEEK_SET);
    uint8_t *buf = malloc(FJ_CHUNK);
    off_t remaining = len;
    while (remaining > 0) {
        size_t want = remaining < FJ_CHUNK ? (size_t)remaining : FJ_CHUNK;
        ssize_t r = read(f, buf, want);
        if (r <= 0) break;
        if (!fj_sendAll(fd, buf, (size_t)r)) break;
        remaining -= r;
    }
    free(buf);
    close(f);
}

#pragma mark - PUT (streamed to a temp file, then moved into place)

static void fj_handlePut(int fd, NSString *fsPath, long long contentLength,
                         const uint8_t *bodyStart, size_t bodyStartLen) {
    struct stat st;
    BOOL existed = lstat(fsPath.fileSystemRepresentation, &st) == 0;
    if (existed && S_ISDIR(st.st_mode)) { fj_sendStatus(fd, 405, nil); return; }

    NSString *parent = fsPath.stringByDeletingLastPathComponent;
    struct stat pst;
    if (lstat(parent.fileSystemRepresentation, &pst) != 0 || !S_ISDIR(pst.st_mode)) {
        fj_sendStatus(fd, 409, nil); return;             // no parent collection
    }

    NSString *tmp = [parent stringByAppendingPathComponent:
        [NSString stringWithFormat:@".fjdav.%u.tmp", arc4random()]];
    int out = open(tmp.fileSystemRepresentation, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (out < 0) { fj_sendStatus(fd, 403, nil); return; }

    BOOL ok = YES;
    long long written = 0;
    if (bodyStartLen) {
        if (write(out, bodyStart, bodyStartLen) != (ssize_t)bodyStartLen) ok = NO;
        written += bodyStartLen;
    }
    uint8_t *buf = malloc(FJ_PUT_CHUNK);
    while (ok && written < contentLength) {
        long long want = contentLength - written;
        if (want > FJ_PUT_CHUNK) want = FJ_PUT_CHUNK;
        ssize_t r = recv(fd, buf, (size_t)want, 0);
        if (r > 0) {
            if (write(out, buf, (size_t)r) != r) { ok = NO; break; }
            written += r;
        } else if (r < 0 && (errno == EINTR || errno == EAGAIN)) {
            continue;
        } else break;
    }
    free(buf);
    close(out);

    if (!ok || written != contentLength) {
        unlink(tmp.fileSystemRepresentation);
        fj_sendStatus(fd, ok ? 400 : 507, nil);
        return;
    }
    if (rename(tmp.fileSystemRepresentation, fsPath.fileSystemRepresentation) != 0) {
        unlink(tmp.fileSystemRepresentation);
        fj_sendStatus(fd, 403, nil);
        return;
    }
    fj_sendStatus(fd, existed ? 204 : 201, nil);
}

#pragma mark - DELETE / MKCOL / MOVE / COPY

static void fj_handleDelete(int fd, NSString *fsPath) {
    struct stat st;
    if (lstat(fsPath.fileSystemRepresentation, &st) != 0) { fj_sendStatus(fd, 404, nil); return; }
    NSError *e = nil;
    if ([[NSFileManager defaultManager] removeItemAtPath:fsPath error:&e])
        fj_sendStatus(fd, 204, nil);
    else
        fj_sendStatus(fd, 403, nil);
}

static void fj_handleMkcol(int fd, NSString *fsPath, BOOL hasBody) {
    if (hasBody) { fj_sendStatus(fd, 415, nil); return; }
    struct stat st;
    if (lstat(fsPath.fileSystemRepresentation, &st) == 0) { fj_sendStatus(fd, 405, nil); return; }
    NSString *parent = fsPath.stringByDeletingLastPathComponent;
    struct stat pst;
    if (lstat(parent.fileSystemRepresentation, &pst) != 0 || !S_ISDIR(pst.st_mode)) {
        fj_sendStatus(fd, 409, nil); return;
    }
    if (mkdir(fsPath.fileSystemRepresentation, 0755) == 0) fj_sendStatus(fd, 201, nil);
    else fj_sendStatus(fd, 403, nil);
}

static void fj_handleMoveCopy(int fd, NSString *fsPath, NSString *destHdr,
                              NSString *overwriteHdr, BOOL isMove) {
    struct stat st;
    if (lstat(fsPath.fileSystemRepresentation, &st) != 0) { fj_sendStatus(fd, 404, nil); return; }
    NSString *dest = fj_mapDestination(destHdr);
    if (!dest) { fj_sendStatus(fd, 400, nil); return; }
    if (!fj_withinRoot(dest, YES)) { fj_sendStatus(fd, 403, nil); return; }

    BOOL destExists = lstat(dest.fileSystemRepresentation, &st) == 0;
    BOOL overwrite = !(overwriteHdr && [overwriteHdr caseInsensitiveCompare:@"F"] == NSOrderedSame);
    if (destExists && !overwrite) { fj_sendStatus(fd, 412, nil); return; }

    NSFileManager *fm = [NSFileManager defaultManager];
    NSError *e = nil;
    if (destExists) [fm removeItemAtPath:dest error:&e];

    BOOL ok;
    e = nil;
    if (isMove) ok = [fm moveItemAtPath:fsPath toPath:dest error:&e];
    else        ok = [fm copyItemAtPath:fsPath toPath:dest error:&e];

    if (ok) fj_sendStatus(fd, destExists ? 204 : 201, nil);
    else    fj_sendStatus(fd, 403, nil);
}

#pragma mark - LOCK / UNLOCK (minimal: real tokens, advisory only)

static void fj_handleLock(int fd, NSString *fsPath) {
    NSString *token = [NSString stringWithFormat:@"opaquelocktoken:%@",
        [[NSUUID UUID] UUIDString].lowercaseString];
    [gLocksLock lock];
    gLocks[token] = fsPath;
    [gLocksLock unlock];

    NSString *xml = [NSString stringWithFormat:
        @"<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"
         "<D:prop xmlns:D=\"DAV:\"><D:lockdiscovery><D:activelock>"
         "<D:locktype><D:write/></D:locktype>"
         "<D:lockscope><D:exclusive/></D:lockscope>"
         "<D:depth>infinity</D:depth>"
         "<D:timeout>Second-3600</D:timeout>"
         "<D:locktoken><D:href>%@</D:href></D:locktoken>"
         "</D:activelock></D:lockdiscovery></D:prop>", fj_xmlEscape(token)];
    fj_sendResponse(fd, 200,
        @{ @"Content-Type": @"application/xml; charset=utf-8",
           @"Lock-Token": [NSString stringWithFormat:@"<%@>", token] },
        [xml dataUsingEncoding:NSUTF8StringEncoding]);
}

static void fj_handleUnlock(int fd, NSString *lockTokenHdr) {
    if (lockTokenHdr) {
        NSString *t = [lockTokenHdr stringByTrimmingCharactersInSet:
            [NSCharacterSet characterSetWithCharactersInString:@"<> "]];
        [gLocksLock lock];
        [gLocks removeObjectForKey:t];
        [gLocksLock unlock];
    }
    fj_sendStatus(fd, 204, nil);
}

#pragma mark - Request parsing + connection handler

static NSString *fj_header(NSDictionary *h, NSString *name) {
    return h[name.lowercaseString];
}

static void fj_handleConnection(int fd) {
    @autoreleasepool {
        // Read the header block (up to \r\n\r\n), keeping any body bytes read.
        NSMutableData *acc = [NSMutableData data];
        uint8_t rbuf[8192];
        NSRange term = NSMakeRange(NSNotFound, 0);
        while (acc.length < FJ_HDR_MAX) {
            ssize_t r = recv(fd, rbuf, sizeof(rbuf), 0);
            if (r > 0) {
                [acc appendBytes:rbuf length:(size_t)r];
                term = [acc rangeOfData:[@"\r\n\r\n" dataUsingEncoding:NSUTF8StringEncoding]
                                options:0 range:NSMakeRange(0, acc.length)];
                if (term.location != NSNotFound) break;
            } else if (r < 0 && (errno == EINTR || errno == EAGAIN)) {
                continue;
            } else break;
        }
        if (term.location == NSNotFound) { fj_sendStatus(fd, 400, nil); return; }

        NSUInteger headEnd = term.location + term.length;
        NSString *head = [[NSString alloc] initWithData:[acc subdataWithRange:NSMakeRange(0, term.location)]
                                               encoding:NSUTF8StringEncoding];
        if (!head) { fj_sendStatus(fd, 400, nil); return; }

        NSArray *lines = [head componentsSeparatedByString:@"\r\n"];
        if (lines.count == 0) { fj_sendStatus(fd, 400, nil); return; }
        NSArray *reqParts = [lines[0] componentsSeparatedByString:@" "];
        if (reqParts.count < 2) { fj_sendStatus(fd, 400, nil); return; }
        NSString *method = [reqParts[0] uppercaseString];
        NSString *rawTarget = reqParts[1];

        NSMutableDictionary *hdr = [NSMutableDictionary dictionary];
        for (NSUInteger i = 1; i < lines.count; i++) {
            NSString *ln = lines[i];
            NSRange c = [ln rangeOfString:@":"];
            if (c.location == NSNotFound) continue;
            NSString *k = [[ln substringToIndex:c.location] lowercaseString];
            NSString *v = [[ln substringFromIndex:c.location + 1]
                stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
            hdr[k] = v;
        }

        // --- Mandatory authentication (constant-time). ---
        NSString *auth = fj_header(hdr, @"authorization");
        BOOL authed = NO;
        if (auth && [auth hasPrefix:@"Basic "]) {
            NSData *dec = [[NSData alloc] initWithBase64EncodedString:[auth substringFromIndex:6] options:0];
            NSString *pair = dec ? [[NSString alloc] initWithData:dec encoding:NSUTF8StringEncoding] : nil;
            NSRange colon = [pair rangeOfString:@":"];
            if (colon.location != NSNotFound) {
                NSString *u = [pair substringToIndex:colon.location];
                NSString *p = [pair substringFromIndex:colon.location + 1];
                // Both compared regardless of early mismatch (constant time).
                BOOL uok = fj_ctEqual(u, gUsername);
                BOOL pok = fj_ctEqual(p, gPassword);
                authed = uok && pok;
            }
        }
        if (!authed) { fj_send401(fd); return; }

        // Strip query/fragment from the request target for path mapping.
        NSString *rawPath = rawTarget;
        NSRange q = [rawPath rangeOfString:@"?"]; if (q.location != NSNotFound) rawPath = [rawPath substringToIndex:q.location];
        NSRange f = [rawPath rangeOfString:@"#"]; if (f.location != NSNotFound) rawPath = [rawPath substringToIndex:f.location];

        if ([method isEqualToString:@"OPTIONS"]) {
            fj_sendResponse(fd, 200,
                @{ @"DAV": @"1,2",
                   @"Allow": @"OPTIONS, GET, HEAD, PUT, DELETE, PROPFIND, PROPPATCH, MKCOL, MOVE, COPY, LOCK, UNLOCK",
                   @"Content-Type": @"text/plain; charset=utf-8" }, nil);
            return;
        }

        NSString *fsPath = fj_mapPath(rawPath);
        if (!fsPath) { fj_sendStatus(fd, 400, nil); return; }

        BOOL creation = [method isEqualToString:@"PUT"] || [method isEqualToString:@"MKCOL"] ||
                        [method isEqualToString:@"MOVE"] || [method isEqualToString:@"COPY"];
        if (!fj_withinRoot(fsPath, creation)) { fj_sendStatus(fd, 403, nil); return; }

        long long clen = [fj_header(hdr, @"content-length") longLongValue];
        const uint8_t *bodyStart = (const uint8_t *)acc.bytes + headEnd;
        size_t bodyStartLen = acc.length - headEnd;

        // Honour Expect: 100-continue (Finder/Windows WebDAV use it on PUT) so
        // the client sends its body instead of stalling.
        NSString *expect = fj_header(hdr, @"expect");
        if (expect && [expect rangeOfString:@"100-continue" options:NSCaseInsensitiveSearch].location != NSNotFound)
            fj_sendString(fd, @"HTTP/1.1 100 Continue\r\n\r\n");

        if ([method isEqualToString:@"PROPFIND"]) {
            fj_handlePropfind(fd, rawPath, fsPath, fj_header(hdr, @"depth"));
        } else if ([method isEqualToString:@"GET"]) {
            fj_handleGet(fd, fsPath, fj_header(hdr, @"range"), NO);
        } else if ([method isEqualToString:@"HEAD"]) {
            fj_handleGet(fd, fsPath, fj_header(hdr, @"range"), YES);
        } else if ([method isEqualToString:@"PUT"]) {
            fj_handlePut(fd, fsPath, clen, bodyStart, bodyStartLen);
        } else if ([method isEqualToString:@"DELETE"]) {
            fj_handleDelete(fd, fsPath);
        } else if ([method isEqualToString:@"MKCOL"]) {
            fj_handleMkcol(fd, fsPath, clen > 0);
        } else if ([method isEqualToString:@"MOVE"]) {
            fj_handleMoveCopy(fd, fsPath, fj_header(hdr, @"destination"), fj_header(hdr, @"overwrite"), YES);
        } else if ([method isEqualToString:@"COPY"]) {
            fj_handleMoveCopy(fd, fsPath, fj_header(hdr, @"destination"), fj_header(hdr, @"overwrite"), NO);
        } else if ([method isEqualToString:@"LOCK"]) {
            fj_handleLock(fd, fsPath);
        } else if ([method isEqualToString:@"UNLOCK"]) {
            fj_handleUnlock(fd, fj_header(hdr, @"lock-token"));
        } else if ([method isEqualToString:@"PROPPATCH"]) {
            // Accepted but not persisted (documented limitation).
            NSString *xml = [NSString stringWithFormat:
                @"<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:multistatus xmlns:D=\"DAV:\">"
                 "<D:response><D:href>%@</D:href>"
                 "<D:propstat><D:status>HTTP/1.1 200 OK</D:status></D:propstat>"
                 "</D:response></D:multistatus>", fj_xmlEscape(rawPath)];
            fj_sendResponse(fd, 207, @{ @"Content-Type": @"application/xml; charset=utf-8" },
                [xml dataUsingEncoding:NSUTF8StringEncoding]);
        } else {
            fj_sendStatus(fd, 501, nil);
        }
    }
}

#pragma mark - Accept loop + socket setup

static void *fj_acceptLoop(void *arg) {
    int listenFD = (int)(intptr_t)arg;
    while (gRunning) {
        struct sockaddr_in6 cli; socklen_t cl = sizeof(cli);
        int c = accept(listenFD, (struct sockaddr *)&cli, &cl);
        if (c < 0) {
            if (errno == EINTR) continue;
            break;                                   // socket closed on stop
        }
        int one = 1;
        setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        struct timeval tv = { .tv_sec = 30, .tv_usec = 0 };
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        dispatch_async(gConnQueue, ^{
            fj_handleConnection(c);
            close(c);
        });
    }
    return NULL;
}

#pragma mark - Defaults, device IP, and the "enabled" popup

static NSString *fj_configPath(void) {
    NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    return docs ? [docs stringByAppendingPathComponent:@"webdav.plist"] : nil;
}

// A per-device random password (avoids a shared hard-coded default that anyone
// on the LAN would know). Ambiguous characters are left out.
static NSString *fj_randomPassword(void) {
    static const char *al = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    uint32_t n = (uint32_t)strlen(al);
    NSMutableString *s = [NSMutableString string];
    for (int i = 0; i < 12; i++) [s appendFormat:@"%c", al[arc4random_uniform(n)]];
    return s;
}

// Write a default webdav.plist on first run so the server works out of the box.
// Only writes when nothing is configured yet (no plist and no NSUserDefaults
// credentials), so it never overwrites the user's own settings.
static void fj_provisionDefaults(void) {
    NSString *path = fj_configPath();
    if (!path) return;
    if ([[NSFileManager defaultManager] fileExistsAtPath:path]) return;
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    if ([[ud stringForKey:@"FJWebDAVUsername"] length] &&
        [[ud stringForKey:@"FJWebDAVPassword"] length]) return;
    NSDictionary *def = @{ @"Enabled": @YES, @"Username": @"filza",
                           @"Password": fj_randomPassword(), @"Port": @8080,
                           @"Root": @"/", @"LoopbackOnly": @NO };
    [def writeToFile:path atomically:YES];
    NSLog(@"[FJWebDAV] wrote default settings to %@", path);
}

// Primary non-loopback IPv4 address (prefers en0 / Wi-Fi) for display.
static NSString *fj_primaryIPv4(void) {
    struct ifaddrs *ifs = NULL, *p;
    NSString *res = nil;
    if (getifaddrs(&ifs) == 0) {
        for (p = ifs; p; p = p->ifa_next) {
            if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET) continue;
            if (!(p->ifa_flags & IFF_UP) || (p->ifa_flags & IFF_LOOPBACK)) continue;
            char ip[INET_ADDRSTRLEN] = {0};
            inet_ntop(AF_INET, &((struct sockaddr_in *)p->ifa_addr)->sin_addr, ip, sizeof(ip));
            NSString *name = @(p->ifa_name);
            if ([name isEqualToString:@"en0"]) { res = @(ip); break; }
            if (!res) res = @(ip);
        }
        freeifaddrs(ifs);
    }
    return res ?: @"<device-ip>";
}

// Present the connection details once the listener is up. Retries until a key
// window exists (the server can start before UIKit is ready).
static void fj_presentInfoPopup(NSString *message, int tries) {
    dispatch_async(dispatch_get_main_queue(), ^{
        UIWindow *key = nil;
        for (UIScene *sc in UIApplication.sharedApplication.connectedScenes) {
            if (![sc isKindOfClass:UIWindowScene.class]) continue;
            for (UIWindow *w in ((UIWindowScene *)sc).windows)
                if (w.isKeyWindow) { key = w; break; }
            if (key) break;
        }
        UIViewController *top = key.rootViewController;
        while (top.presentedViewController) top = top.presentedViewController;
        BOOL busy = top && (top.isBeingPresented || top.isBeingDismissed);
        if (!key || !top || busy) {
            if (tries < 15)
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 1 * NSEC_PER_SEC),
                               dispatch_get_main_queue(), ^{ fj_presentInfoPopup(message, tries + 1); });
            return;
        }
        UIAlertController *a = [UIAlertController alertControllerWithTitle:@"WebDAV enabled"
                                                                  message:message
                                                           preferredStyle:UIAlertControllerStyleAlert];
        [a addAction:[UIAlertAction actionWithTitle:@"Copy" style:UIAlertActionStyleDefault
            handler:^(UIAlertAction *x) { UIPasteboard.generalPasteboard.string = message; }]];
        [a addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleCancel handler:nil]];
        [top presentViewController:a animated:YES completion:nil];
    });
}

static BOOL fj_loadConfig(NSError **error) {
    NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    NSDictionary *plist = nil;
    if (docs) {
        NSString *cfg = [docs stringByAppendingPathComponent:@"webdav.plist"];
        if ([[NSFileManager defaultManager] fileExistsAtPath:cfg])
            plist = [NSDictionary dictionaryWithContentsOfFile:cfg];
    }
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];

    NSString *(^str)(NSString *) = ^NSString *(NSString *key) {
        id v = plist[key]; if ([v isKindOfClass:[NSString class]] && [v length]) return v;
        id u = [ud objectForKey:[@"FJWebDAV" stringByAppendingString:key]];
        return [u isKindOfClass:[NSString class]] ? u : nil;
    };
    NSInteger (^intg)(NSString *, NSInteger) = ^NSInteger(NSString *key, NSInteger def) {
        id v = plist[key]; if ([v respondsToSelector:@selector(integerValue)]) return [v integerValue];
        id u = [ud objectForKey:[@"FJWebDAV" stringByAppendingString:key]];
        return u ? [u integerValue] : def;
    };
    BOOL (^boolg)(NSString *, BOOL) = ^BOOL(NSString *key, BOOL def) {
        id v = plist[key]; if ([v respondsToSelector:@selector(boolValue)]) return [v boolValue];
        id u = [ud objectForKey:[@"FJWebDAV" stringByAppendingString:key]];
        return u ? [u boolValue] : def;
    };

    gUsername = str(@"Username");
    gPassword = str(@"Password");
    NSString *root = str(@"Root");
    gRootPath = (root.length && [root hasPrefix:@"/"]) ? root : @"/";
    gPort = intg(@"Port", 8080);
    if (gPort < 1024 || gPort > 65535) gPort = 8080;
    gLoopback = boolg(@"LoopbackOnly", NO);

    if (gUsername.length == 0 || gPassword.length == 0) {
        if (error) *error = [NSError errorWithDomain:@"FJWebDAV" code:1 userInfo:
            @{ NSLocalizedDescriptionKey:
               @"Username and Password are both required; refusing to start without them." }];
        return NO;
    }
    return YES;
}

#pragma mark - FJWebDAVServer

@implementation FJWebDAVServer

+ (instancetype)shared {
    static FJWebDAVServer *s; static dispatch_once_t once;
    dispatch_once(&once, ^{ s = [FJWebDAVServer new]; });
    return s;
}

- (BOOL)startWithError:(NSError **)error {
    @synchronized (self) {
        if (gRunning) {
            if (error) *error = [NSError errorWithDomain:@"FJWebDAV" code:2 userInfo:
                @{ NSLocalizedDescriptionKey: @"Already running." }];
            return NO;
        }
        fj_provisionDefaults();            // first-run defaults so it just works
        if (!fj_loadConfig(error)) return NO;

        if (!gConnQueue)
            gConnQueue = dispatch_queue_create("com.filza.fjwebdav.conn", DISPATCH_QUEUE_CONCURRENT);
        if (!gLocks)     gLocks = [NSMutableDictionary dictionary];
        if (!gLocksLock) gLocksLock = [NSLock new];

        int s = socket(AF_INET6, SOCK_STREAM, 0);
        if (s < 0) { if (error) *error = [NSError errorWithDomain:@"FJWebDAV" code:3 userInfo:
            @{ NSLocalizedDescriptionKey: @"socket() failed." }]; return NO; }
        int one = 1;
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        int off = 0;                                  // dual-stack: accept IPv4 too
        setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof(off));

        struct sockaddr_in6 addr; memset(&addr, 0, sizeof(addr));
        addr.sin6_family = AF_INET6;
        addr.sin6_port = htons((uint16_t)gPort);
        addr.sin6_addr = gLoopback ? in6addr_loopback : in6addr_any;

        if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
            close(s);
            if (error) *error = [NSError errorWithDomain:@"FJWebDAV" code:4 userInfo:
                @{ NSLocalizedDescriptionKey:
                   [NSString stringWithFormat:@"bind() to port %ld failed (%s).",
                    (long)gPort, strerror(errno)] }];
            return NO;
        }
        if (listen(s, 16) != 0) {
            close(s);
            if (error) *error = [NSError errorWithDomain:@"FJWebDAV" code:5 userInfo:
                @{ NSLocalizedDescriptionKey: @"listen() failed." }];
            return NO;
        }

        gListenFD = s;
        gRunning = YES;
        pthread_create(&gAcceptTid, NULL, fj_acceptLoop, (void *)(intptr_t)s);
        pthread_detach(gAcceptTid);
        NSLog(@"[FJWebDAV] listening on %@:%ld root=%@",
              gLoopback ? @"127.0.0.1" : @"0.0.0.0", (long)gPort, gRootPath);

        // "Enabled and working" popup with the connection details.
        NSString *msg = [NSString stringWithFormat:
            @"Connect from your computer:\n\nURL:  http://%@:%ld/\nUser:  %@\nPassword:  %@",
            gLoopback ? @"127.0.0.1" : fj_primaryIPv4(), (long)gPort, gUsername, gPassword];
        fj_presentInfoPopup(msg, 0);
        return YES;
    }
}

- (void)stop {
    @synchronized (self) {
        if (!gRunning) return;
        gRunning = NO;
        if (gListenFD >= 0) { shutdown(gListenFD, SHUT_RDWR); close(gListenFD); gListenFD = -1; }
        NSLog(@"[FJWebDAV] stopped");
    }
}

- (BOOL)isRunning { return gRunning; }
- (NSInteger)port { return gRunning ? gPort : 0; }
- (NSString *)displayURL {
    if (!gRunning) return nil;
    return [NSString stringWithFormat:@"http://<device-ip>:%ld/", (long)gPort];
}

@end

#pragma mark - C shims + autostart

void FJWebDAVMaybeAutostart(void) {
    @autoreleasepool {
        fj_provisionDefaults();            // first run: write defaults (Enabled=YES)
        NSError *cfgErr = nil;
        if (!fj_loadConfig(&cfgErr)) {
            // Missing creds just means "stay off" — not an error worth shouting.
            return;
        }
        NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
        NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
        NSDictionary *plist = docs ? [NSDictionary dictionaryWithContentsOfFile:
            [docs stringByAppendingPathComponent:@"webdav.plist"]] : nil;
        BOOL enabled = [plist[@"Enabled"] boolValue] || [ud boolForKey:@"FJWebDAVEnabled"];
        if (!enabled) return;

        NSError *e = nil;
        if (![[FJWebDAVServer shared] startWithError:&e])
            NSLog(@"[FJWebDAV] autostart failed: %@", e.localizedDescription);
    }
}

BOOL FJWebDAVStart(void) {
    NSError *e = nil;
    BOOL ok = [[FJWebDAVServer shared] startWithError:&e];
    if (!ok) NSLog(@"[FJWebDAV] start failed: %@", e.localizedDescription);
    return ok;
}
void FJWebDAVStop(void) { [[FJWebDAVServer shared] stop]; }
BOOL FJWebDAVIsRunning(void) { return [[FJWebDAVServer shared] isRunning]; }
