// SPDX-License-Identifier: MIT
// Install the OS volume's staged system apps into the persistent Data volume with
// iOS's own SystemAppMigrator, then mark the persisted LaunchServices store reusable.
//
// The kernel (boot-arg staged-apps=1) copies /private/var/staged_system_apps from the
// sealed OS volume into Data once, before launchd starts. This daemon runs Apple's
// com.apple.migrationpluginwrapper -> SystemAppMigrator.migrator in its native mobile
// role so installcoordinationd/installd install and register the apps under
// /private/var/containers/Bundle/Application. Once they are installed, lsd rebuilds the
// LaunchServices store; after lsd is idle the store is force-saved and flushed, and the
// ready marker lets the kernel keep the store on later boots.
#include <Block.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#include <objc/message.h>
#include <objc/runtime.h>

#define STAGED_COPY_MARKER "/private/var/db/.sheng-staged-apps"
#define STAGED_DIR "/private/var/staged_system_apps"
#define INSTALLED_MARKER "/private/var/ngpu/system-apps-installed"
#define DAEMON_LOG "/private/var/ngpu/stagedapps.log"
#define PLUGIN_PATH "/System/Library/DataClassMigrators/SystemAppMigrator.migrator"
#define PLUGIN_ID "com.apple.MobileInstallation.SystemAppMigrator"
#define INSTALL_TIMEOUT 1200

static volatile sig_atomic_t plugin_done;

static void
logmsg(const char *fmt, ...)
{
    FILE *f = fopen(DAEMON_LOG, "a");
    if (f == NULL) {
        return;
    }
    time_t now = time(NULL);
    struct tm tm;
    localtime_r(&now, &tm);
    fprintf(f, "%04d-%02d-%02dT%02d:%02d:%02d ", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
        tm.tm_hour, tm.tm_min, tm.tm_sec);
    va_list ap;
    va_start(ap, fmt);
    vfprintf(f, fmt, ap);
    va_end(ap);
    fputc('\n', f);
    fclose(f);
}

static int
fullsync_fd(int fd)
{
#ifdef F_FULLFSYNC
    if (fcntl(fd, F_FULLFSYNC, 0) == 0) {
        return 0;
    }
#endif
    return fsync(fd);
}

static void
fullsync_path(const char *path)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        fd = open(path, O_WRONLY);
    }
    if (fd >= 0) {
        (void)fullsync_fd(fd);
        close(fd);
    }
}

static int
write_marker(const char *marker)
{
    char tmp[PATH_MAX];
    int n = snprintf(tmp, sizeof(tmp), "%s.tmp", marker);
    if (n <= 0 || (size_t)n >= sizeof(tmp)) {
        return -1;
    }
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        logmsg("open %s failed errno=%d", tmp, errno);
        return -1;
    }
    static const char body[] = "ready\n";
    ssize_t written = write(fd, body, sizeof(body) - 1);
    int ok = (written == (ssize_t)(sizeof(body) - 1)) && fullsync_fd(fd) == 0;
    close(fd);
    if (!ok) {
        unlink(tmp);
        logmsg("write %s failed errno=%d", tmp, errno);
        return -1;
    }
    if (rename(tmp, marker) != 0) {
        unlink(tmp);
        logmsg("rename %s failed errno=%d", marker, errno);
        return -1;
    }
    fullsync_path("/private/var/ngpu");
    logmsg("marker written: %s", marker);
    return 0;
}

static int
count_staged_apps(void)
{
    DIR *d = opendir(STAGED_DIR);
    if (d == NULL) {
        return errno == ENOENT ? 0 : -1;
    }
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") != 0 && strcmp(de->d_name, "..") != 0) {
            n++;
        }
    }
    closedir(d);
    return n;
}

static int
probe_installed_apps(void)
{
    static const char *const ids[] = {
        "com.apple.mobilesafari",
        "com.apple.weather",
        "com.apple.AppStore",
        "com.apple.mobileslideshow",
    };
    static const char prefix[] = "/private/var/containers/Bundle/Application/";
    Class rec_class = objc_getClass("LSApplicationRecord");
    Class string_class = objc_getClass("NSString");
    if (rec_class == Nil || string_class == Nil) {
        return 0;
    }
    SEL string_sel = sel_registerName("stringWithUTF8String:");
    SEL alloc_sel = sel_registerName("alloc");
    SEL init_sel = sel_registerName("initWithBundleIdentifier:allowPlaceholder:error:");
    SEL responds_sel = sel_registerName("respondsToSelector:");
    SEL bundle_url_sel = sel_registerName("URL");
    SEL path_sel = sel_registerName("path");
    SEL utf8_sel = sel_registerName("UTF8String");
    int ready = 1;
    for (size_t i = 0; i < sizeof(ids) / sizeof(ids[0]); ++i) {
        id bid = ((id (*)(id, SEL, const char *))objc_msgSend)((id)string_class, string_sel, ids[i]);
        id record_alloc = ((id (*)(id, SEL))objc_msgSend)((id)rec_class, alloc_sel);
        id error = nil;
        id record = ((id (*)(id, SEL, id, BOOL, id *))objc_msgSend)(record_alloc, init_sel, bid, NO, &error);
        if (record == nil) {
            ready = 0;
            continue;
        }
        BOOL responds = ((BOOL (*)(id, SEL, SEL))objc_msgSend)(record, responds_sel, bundle_url_sel);
        if (!responds) {
            ready = 0;
            continue;
        }
        id url = ((id (*)(id, SEL))objc_msgSend)(record, bundle_url_sel);
        id path = url != nil ? ((id (*)(id, SEL))objc_msgSend)(url, path_sel) : nil;
        const char *p = path != nil ? ((const char *(*)(id, SEL))objc_msgSend)(path, utf8_sel) : NULL;
        if (p == NULL || strncmp(p, prefix, sizeof(prefix) - 1) != 0) {
            ready = 0;
        }
    }
    return ready;
}

static int
run_system_app_migrator_once(void)
{
    void *framework = dlopen("/System/Library/PrivateFrameworks/DataMigration.framework/DataMigration",
        RTLD_NOW | RTLD_GLOBAL);
    if (framework == NULL) {
        logmsg("dlopen DataMigration failed: %s", dlerror());
        return -1;
    }
    Class conn_class = objc_getClass("DMMigrationPluginWrapperConnection");
    Class param_class = objc_getClass("DMPluginParameters");
    Class dict_class = objc_getClass("NSDictionary");
    Class string_class = objc_getClass("NSString");
    if (conn_class == Nil || param_class == Nil || dict_class == Nil || string_class == Nil) {
        logmsg("DataMigration classes missing");
        return -2;
    }
    id conn = ((id (*)(id, SEL))objc_msgSend)((id)conn_class, sel_registerName("alloc"));
    conn = ((id (*)(id, SEL))objc_msgSend)(conn, sel_registerName("init"));
    if (conn == nil) {
        logmsg("DMMigrationPluginWrapperConnection init failed");
        return -3;
    }
    ((void (*)(id, SEL))objc_msgSend)(conn, sel_registerName("resume"));
    id empty = ((id (*)(id, SEL))objc_msgSend)((id)dict_class, sel_registerName("dictionary"));
    id params = ((id (*)(id, SEL))objc_msgSend)((id)param_class, sel_registerName("alloc"));
    params = ((id (*)(id, SEL, id, id))objc_msgSend)(params,
        sel_registerName("initWithDispositionSupersetOfContext:backupDeviceUUID:"), empty, nil);
    if (params == nil) {
        logmsg("DMPluginParameters init failed");
        ((void (*)(id, SEL))objc_msgSend)(conn, sel_registerName("invalidate"));
        return -4;
    }
    SEL string_sel = sel_registerName("stringWithUTF8String:");
    id plugin_path = ((id (*)(id, SEL, const char *))objc_msgSend)((id)string_class, string_sel, PLUGIN_PATH);
    id plugin_id = ((id (*)(id, SEL, const char *))objc_msgSend)((id)string_class, string_sel, PLUGIN_ID);
    plugin_done = 0;
    void (^stack_done)(void) = ^{ plugin_done = 1; };
    void (^done)(void) = (void (^)(void))Block_copy(stack_done);
    ((void (*)(id, SEL, id, id, id, void (^)(void)))objc_msgSend)(conn,
        sel_registerName("runPluginAtPath:withIdentifier:parameters:completion:"), plugin_path, plugin_id, params, done);
    for (int waited = 0; waited < INSTALL_TIMEOUT && !plugin_done; ++waited) {
        sleep(1);
        if (waited % 30 == 29) {
            logmsg("SystemAppMigrator running: %ds staged=%d probe=%d", waited + 1,
                count_staged_apps(), probe_installed_apps());
        }
    }
    ((void (*)(id, SEL))objc_msgSend)(conn, sel_registerName("invalidate"));
    Block_release(done);
    if (!plugin_done) {
        logmsg("SystemAppMigrator timed out after %ds", INSTALL_TIMEOUT);
        return -5;
    }
    logmsg("SystemAppMigrator completion delivered");
    return 0;
}

static void
install_staged_apps(void)
{
    int staged = -1;
    for (int i = 0; i < 60; ++i) {
        if (access(INSTALLED_MARKER, R_OK) == 0) {
            return;
        }
        if (access(STAGED_COPY_MARKER, R_OK) == 0) {
            break;
        }
        staged = count_staged_apps();
        if (staged > 0) {
            logmsg("staged dir present without complete-copy marker (%d entries); refusing partial install", staged);
            return;
        }
        sleep(1);
    }
    if (access(INSTALLED_MARKER, R_OK) == 0) {
        return;
    }
    if (access(STAGED_COPY_MARKER, R_OK) != 0) {
        logmsg("staged copy marker absent after wait; skipping install");
        return;
    }
    staged = count_staged_apps();
    if (staged > 0) {
        logmsg("staged apps present: %d entries", staged);
        sleep(2);
        int installed = 0;
        for (int attempt = 1; attempt <= 3; ++attempt) {
            logmsg("starting SystemAppMigrator (attempt %d)", attempt);
            int rc = run_system_app_migrator_once();
            staged = count_staged_apps();
            installed = probe_installed_apps();
            logmsg("attempt %d rc=%d staged=%d installed_probe=%d", attempt, rc, staged, installed);
            if (installed && staged <= 0) {
                break;
            }
            sleep(10);
        }
        if (installed && staged <= 0) {
            write_marker(INSTALLED_MARKER);
            logmsg("staged system apps installed");
        } else {
            logmsg("staged system app installation not verified (staged=%d installed_probe=%d)", staged, installed);
            if (staged == 0 && access(STAGED_COPY_MARKER, R_OK) == 0) {
                unlink(STAGED_COPY_MARKER);
                logmsg("removed kernel staged copy marker for retry on next boot");
            }
        }
    } else if (staged == 0) {
        if (probe_installed_apps()) {
            write_marker(INSTALLED_MARKER);
            logmsg("staged apps already installed");
        } else if (access(STAGED_COPY_MARKER, R_OK) == 0) {
            unlink(STAGED_COPY_MARKER);
            logmsg("staged dir empty but apps missing; removed copy marker for retry");
        }
    } else {
        logmsg("staged apps directory unavailable (errno=%d)", errno);
    }
}

int
main(void)
{
    logmsg("start");
    install_staged_apps();
    return 0;
}
