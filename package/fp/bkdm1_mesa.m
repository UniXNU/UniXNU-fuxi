/*
 * bkdm1_mesa.m - Touch ID (Mesa) biometrickitd plugin (/usr/lib/libBKDM1.dylib)
 * for REDMI K90 (annibale, SM8750, QFS4008 ultrasonic sensor).
 *
 * Loaded by Apple's signed /usr/libexec/biometrickitd -module 1 via dlopen().
 * Subclasses BiometricSupport's BiometricKitXPCServer and drives /dev/annibale-fp.
 */

#import <Foundation/Foundation.h>
#import <IOKit/IOKitLib.h>
#include <CommonCrypto/CommonDigest.h>
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <notify.h>
#include <objc/message.h>
#include <os/log.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "FuxiFpAbi.h"
#include "bkdm1_alignment.h"
#include "bkdm1_private.h"

#define BKDM1_FP_DIR                "/private/var/ngpu/fuxi-fp"
#define BKDM1_PROTECTED_CFG_PLIST   "/private/var/ngpu/fuxi-fp/protected_config.plist"
#define BKDM1_SW_PASSCODE_PLIST     "/var/mobile/Library/Preferences/com.hakios.passcode.plist"

static bool
bkdm1_has_software_passcode(void)
{
	return access(BKDM1_SW_PASSCODE_PLIST, F_OK) == 0;
}

/* The 23G90 aks_get_device_state output is 66 bytes. Its prefix carries
 * the same flags as get_lock_state and the remaining passcode delay. */
struct bkdm1_device_state {
	uint32_t flags;
	uint32_t lockState;
	uint64_t backoff;
	uint8_t rest[50];
} __attribute__((packed));

static bool
bkdm1_read_device_state(struct bkdm1_device_state *state)
{
	typedef int (*ReadState)(int32_t, struct bkdm1_device_state *);
	static dispatch_once_t once;
	static ReadState readState;
	dispatch_once(&once, ^{
		void *image = dlopen("/System/Library/PrivateFrameworks/AppleKeyStore.framework/AppleKeyStore",
		    RTLD_LAZY | RTLD_LOCAL);
		if (image) {
			readState = (ReadState)dlsym(image, "aks_get_device_state");
		}
	});
	return readState && readState(0, state) == 0;
}

static uint32_t
bkdm1_query_aks_flags(bool *out_ok)
{
	if (out_ok != NULL) {
		*out_ok = false;
	}
	io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault,
	    IOServiceMatching("AppleKeyStore"));
	if (svc == IO_OBJECT_NULL) {
		return 0;
	}
	io_connect_t conn = IO_OBJECT_NULL;
	kern_return_t kr = IOServiceOpen(svc, mach_task_self(), 0, &conn);
	IOObjectRelease(svc);
	if (kr != KERN_SUCCESS || conn == IO_OBJECT_NULL) {
		return 0;
	}
	uint64_t in_scalar = 0;
	uint64_t out_scalar = 0;
	uint32_t out_cnt = 1;
	kr = IOConnectCallScalarMethod(conn, kAKSSelectorGetLockState,
	    &in_scalar, 1, &out_scalar, &out_cnt);
	IOServiceClose(conn);
	if (kr != KERN_SUCCESS || out_cnt < 1) {
		return 0;
	}
	if (out_ok != NULL) {
		*out_ok = true;
	}
	return (uint32_t)out_scalar;
}

@interface BiometricKitXPCServerMesa : BiometricKitXPCServer {
	int _devFd;
	dispatch_queue_t _hwQueue;
	pthread_mutex_t _alignLock;
	uint8_t _alignBuf[BKDM1_ALIGNMENT_BYTES];
	_Atomic uint64_t _activeSeq;
	__weak BiometricOperation *_currentOp;
	__weak BiometricMatchOperation *_extendEnrollOp;
	uint32_t _bioFailCount;
	BOOL _bioLockedOut;
	int _lockNotifyToken;
	int _passcodeNotifyToken;
	int _userUnlockEnabled;
	int _userIdentEnabled;
	int _userLoginEnabled;
	int _userApplePayEnabled;
	int _sysBiometryEnabled;
	int _sysUnlockEnabled;
	int _sysIdentEnabled;
	int _sysLoginEnabled;
	int _sysUnlockLifetime;
	NSUUID *_catacombUUID;
	BOOL _hasPersistedCatacombUUID;
	uint8_t _persistedCatacombUUID[16];
	uint32_t _userCatalogFlags;
	BOOL _loadingUserCatalog;
	int _catalogStartupError;
#if BKDM1_TRACE
	NSUUID *_lastPublishedUUID;
#endif
	struct bkdm1_last_match_event _lastMatch;
}
- (instancetype)initWithDeviceFD:(int)fd;
- (void)shutdown;
- (int)performGetIdentitiesListCommand:(uint32_t)uid outBuffer:(NSMutableData *)buf;
@end

@implementation BiometricKitXPCServerMesa

#include "bkdm1_trace.inc"
#include "bkdm1_catacomb.inc"

- (instancetype)initWithDeviceFD:(int)fd
{
	_devFd = fd;
	pthread_mutex_init(&_alignLock, NULL);
	bkdm1_build_alignment_packet(_alignBuf, 0, false);
	atomic_store(&_activeSeq, 0);
	_hwQueue = dispatch_queue_create("org.unixnu.fuxi.bkdm1.hw", DISPATCH_QUEUE_SERIAL);
	[self loadPersistedConfig];

	self = [super init];
	if (self != nil) {
		/* The sole module failing initialization makes biometrickitd abort.
		 * Keep the listener alive to report the actual catalog error. */
		_catalogStartupError = [self prepareMesaCatalog];
		if (_catalogStartupError) {
			BK_TRACE("server.catalog.failed rc=%#x", _catalogStartupError);
			os_log_error(__osLog, "BKDM1: catalog initialization failed rc=%#x", _catalogStartupError);
			[super clearTemplateListForUser:[self currentAccountUserID]];
		} else {
			BK_TRACE("server.ready identities=%llu", (unsigned long long)[self identitiesCount]);
		}
		[self registerKeybagNotifications];
	}
	return self;
}

- (void)shutdown
{
	BK_TRACE("server.shutdown");
	atomic_fetch_add(&_activeSeq, 1);
	_currentOp = nil;
	_extendEnrollOp = nil;
	bkdm1_post_fod_hud(kAnnibaleFODHudHidden);
	if (_lockNotifyToken != -1) {
		notify_cancel(_lockNotifyToken);
		_lockNotifyToken = -1;
	}
	if (_passcodeNotifyToken != -1) {
		notify_cancel(_passcodeNotifyToken);
		_passcodeNotifyToken = -1;
	}
	if (_devFd >= 0) {
		(void)ioctl(_devFd, FUXI_FP_IOC_CANCEL);
		close(_devFd);
		_devFd = -1;
	}
}

/*
 * BiometricKitXPCServer queries UMUserManager on operations without an explicit
 * BKFilterUserID (Phase 2 BKExtendEnrollTouchIDOperation, lockscreen match, and
 * LAContext match). On single-user iOS (mobile = 501), UMUserManager inside a
 * root daemon otherwise resolves to uid 0 and fails identitiesOfUser:0 (0x105).
 */
- (uint32_t)currentAccountUserID
{
	return 501u;
}

- (BOOL)hasMultipleUserAccounts
{
	return NO;
}

- (int)initMatchOperation:(BiometricMatchOperation *)op
                   filter:(NSDictionary *)filter
                  options:(NSDictionary *)options
                   client:(id)client
{
	BiometricKitIdentity *filterIdent = nil;
	id rawIdent = filter[@"BKFilterIdentity"];
	if ([rawIdent isKindOfClass:[BiometricKitIdentity class]]) {
		filterIdent = (BiometricKitIdentity *)rawIdent;
	} else if ([rawIdent isKindOfClass:[NSArray class]]) {
		id first = [(NSArray *)rawIdent firstObject];
		if ([first isKindOfClass:[BiometricKitIdentity class]]) {
			filterIdent = (BiometricKitIdentity *)first;
		}
	}

	NSNumber *extend = options[@"BKOptionMatchForExtendEnrollment"];
	BOOL isExtend = filterIdent != nil && [extend isKindOfClass:[NSNumber class]] && extend.boolValue;

	NSMutableDictionary *normFilter = filter ? [filter mutableCopy] : [NSMutableDictionary dictionary];
	if (normFilter[@"BKFilterUserID"] == nil) {
		uint32_t uid = (filterIdent != nil && filterIdent.userID != 0) ? filterIdent.userID : 501u;
		normFilter[@"BKFilterUserID"] = @(uid);
	}

	NSMutableDictionary *normOpts = options ? [options mutableCopy] : [NSMutableDictionary dictionary];
	if (filterIdent != nil && normOpts[@"BKOptionMatchSelectedIdentities"] == nil) {
		normOpts[@"BKOptionMatchSelectedIdentities"] = @[filterIdent];
	}
	BK_TRACE("match.init inferredExtend=%d hasIdentity=%d extendKey=%d userKey=%d", isExtend,
	    filterIdent != nil, options[@"BKOptionMatchForExtendEnrollment"] != nil, filter[@"BKFilterUserID"] != nil);
	int rc = [super initMatchOperation:op filter:normFilter options:normOpts client:client];
	BK_TRACE("match.init.result rc=%#x", rc);
	if (rc != 0) {
		os_log_error(__osLog, "BKDM1: initMatchOperation failed rc=0x%x extend=%d", rc, (int)isExtend);
		return rc;
	}
	if (isExtend && !op.forUnlock && !op.forCredentialSet) {
		op.stopOnSuccess = NO;
		_extendEnrollOp = op;
	} else if (_extendEnrollOp == op) {
		_extendEnrollOp = nil;
	}
	return 0;
}

- (BOOL)getEnabledForUnlock
{
	bool ok = false;
	uint32_t flags = bkdm1_query_aks_flags(&ok);
	if (bkdm1_has_software_passcode()) {
		flags &= ~kAKSFlagNoPin;
	}
	BK_TRACE("unlock.config query=%d locked=%d firstUnlockDone=%d threshold=%d user=%d system=%d biometry=%d",
	    ok, !!(flags & kAKSFlagLocked), !!(flags & kAKSFlagBeenUnlocked), !!(flags & kAKSFlagThreshold),
	    _userUnlockEnabled, _sysUnlockEnabled, _sysBiometryEnabled);
	if (ok && (flags & kAKSFlagNoPin) != 0) {
		return NO;
	}
	return (_userUnlockEnabled != 0 && _sysUnlockEnabled != 0 && _sysBiometryEnabled != 0);
}

- (int)performGetDeviceHardwareStateCommand:(uint32_t *)outState
{
	if (_catalogStartupError) {
		return _catalogStartupError;
	}
	if (outState != NULL) {
		*outState = 2u; /* 2 = healthy sensor hardware (verified against libBKDM2 0x2a222cb60) */
	}
	return 0;
}

- (int)performGetSKSLockStateCommand:(uint32_t)uid outState:(uint32_t *)outState
{
	struct bkdm1_device_state info = { 0 };
	bool ok = bkdm1_read_device_state(&info);
	uint32_t flags = info.flags;
	if (bkdm1_has_software_passcode() && (!ok || (flags & kAKSFlagNoPin) != 0)) {
		ok = true;
		flags = (flags & ~kAKSFlagNoPin) | kAKSFlagBeenUnlocked;
	}
	if (ok && (flags & kAKSFlagLocked) == 0 && (flags & kAKSFlagBeenUnlocked) != 0) {
		_bioFailCount = 0;
		_bioLockedOut = NO;
	}
	bool unlockEnabled = _userUnlockEnabled && _sysUnlockEnabled && _sysBiometryEnabled;
	bool applePayEnabled = _userApplePayEnabled && _sysBiometryEnabled;
	uint32_t state = bkdm1_sks_lockout_state(ok, flags, info.backoff, _bioLockedOut,
	    unlockEnabled, applePayEnabled);
	BK_TRACE("lock.state query=%d locked=%d firstUnlockDone=%d threshold=%d delayed=%d enabled=%d pay=%d lockout=%#x",
	    ok, !!(flags & kAKSFlagLocked), !!(flags & kAKSFlagBeenUnlocked), !!(flags & kAKSFlagThreshold),
	    info.backoff != 0, unlockEnabled, applePayEnabled, state);
	if (outState != NULL) {
		*outState = state;
	}
	return 0;
}

- (int)performRequestMaxIdentityCountCommand:(uint32_t *)outCount
{
	if (outCount != NULL) {
		*outCount = FUXI_FP_MAX_IDENTITIES;
	}
	return 0;
}

- (int)performGetFreeIdentityCountCommand:(uint32_t)uid outCount:(uint32_t *)outCount
{
	if (_catalogStartupError) {
		return _catalogStartupError;
	}
	struct fuxi_fp_list list;
	memset(&list, 0, sizeof(list));
	uint32_t used = 0;
	if (ioctl(_devFd, FUXI_FP_IOC_LIST, &list) == 0) {
		for (uint32_t i = 0; i < list.count && i < FUXI_FP_MAX_IDENTITIES; i++) {
			if (uid == 0xffffffffu || list.items[i].uid == uid) {
				used++;
			}
		}
	} else {
		return errno ?: EIO;
	}
	if (outCount != NULL) {
		*outCount = used < FUXI_FP_MAX_IDENTITIES ? (FUXI_FP_MAX_IDENTITIES - used) : 0u;
	}
	return 0;
}

- (int)performGetFreeIdentityCountCommand:(uint32_t)uid group:(const void *)group outCount:(uint32_t *)outCount
{
	(void)group;
	return [self performGetFreeIdentityCountCommand:uid outCount:outCount];
}

- (int)performGetTemplatesValidityCommand:(uint32_t)uid isValid:(BOOL *)outValid
{
	(void)uid;
	int rc = [self verifyMesaCatalog];
	if (outValid != NULL) {
		*outValid = rc == 0;
	}
	return rc;
}

- (int)performIsXARTAvailableCommand:(BOOL *)outAvail
{
	if (outAvail != NULL) {
		*outAvail = NO;
	}
	return 0;
}

- (int)performGetBiometrickitdInfoCommand:(struct bkdm1_daemon_info *)info
{
	if (info != NULL) {
		memset(info, 0, sizeof(*info));
		info->version = FUXI_FP_ABI_VERSION;
		info->status = 0;
		info->max_templates = FUXI_FP_MAX_IDENTITIES;
		struct fuxi_fp_status st;
		if (ioctl(_devFd, FUXI_FP_IOC_GET_STATUS, &st) == 0) {
			info->sensor_id = st.chip_id;
		}
	}
	return 0;
}

- (int)performGetIdentitiesListCommand:(uint32_t)uid outBuffer:(NSMutableData *)buf
{
	if (buf == nil) {
		return EINVAL;
	}
	[buf setLength:0];
	if (_catalogStartupError) {
		return _catalogStartupError;
	}
	struct fuxi_fp_list list;
	memset(&list, 0, sizeof(list));
	if (ioctl(_devFd, FUXI_FP_IOC_LIST, &list) != 0) {
		return errno ? errno : EIO;
	}
	for (uint32_t i = 0; i < list.count && i < FUXI_FP_MAX_IDENTITIES; i++) {
		if (uid != 0xffffffffu && list.items[i].uid != uid) {
			continue;
		}
		struct bkdm1_sep_ident rec;
		rec.uid = list.items[i].uid;
		memcpy(rec.uuid, list.items[i].uuid, 16);
		[buf appendBytes:&rec length:sizeof(rec)];
	}
	return 0;
}

- (int)performGetIdentityRecordsCommand:(NSMutableData *)buf
{
	if (buf == nil) {
		return EINVAL;
	}
	[buf setLength:0];
	if (_catalogStartupError) {
		return _catalogStartupError;
	}
	struct fuxi_fp_list list;
	memset(&list, 0, sizeof(list));
	if (ioctl(_devFd, FUXI_FP_IOC_LIST, &list) != 0) {
		return errno ? errno : EIO;
	}
	for (uint32_t i = 0; i < list.count && i < FUXI_FP_MAX_IDENTITIES; i++) {
		struct bkdm1_identity_record rec;
		memset(&rec, 0, sizeof(rec));
		rec.ident.uid = list.items[i].uid;
		memcpy(rec.ident.uuid, list.items[i].uuid, 16);
		rec.flags = 1u;
		[buf appendBytes:&rec length:sizeof(rec)];
	}
	return 0;
}

- (int)performGetBioDeviceListCommand:(NSMutableData *)buf
{
	if (buf != nil) {
		[buf setLength:0];
	}
	return 0;
}

- (int)performRemoveIdentityCommand:(const struct bkdm1_sep_ident *)ident
{
	if (ident == NULL || ident->uid != [self currentAccountUserID]) {
		return EINVAL;
	}
	NSRecursiveLock *lock = [self catacombLock];
	[lock lock];
	NSUUID *uuid = [[NSUUID alloc] initWithUUIDBytes:ident->uuid];
	int rc = [self verifyMesaCatalog];
	if (!rc && (_loadingUserCatalog || ![super getIdentityObjectByUserID:ident->uid UUID:uuid])) {
		rc = ESTALE;
	}
	BK_TRACE("remove.command check=%#x recentKnown=%d recentTarget=%d", rc,
	    _lastPublishedUUID != nil, [_lastPublishedUUID isEqual:uuid]);
	if (rc) {
		[lock unlock];
		return rc;
	}
	struct fuxi_fp_delete_req req;
	memset(&req, 0, sizeof(req));
	req.mode = FUXI_FP_DELETE_BY_UUID;
	req.uid = ident->uid;
	memcpy(req.uuid, ident->uuid, 16);
	rc = ioctl(_devFd, FUXI_FP_IOC_DELETE, &req) == 0 ? 0 : (errno ?: EIO);
	BK_TRACE("remove.driver errno=%d", rc);
	[lock unlock];
	return rc;
}

- (int)performRemoveUserDataCommand:(uint32_t)uid
{
	if (uid != [self currentAccountUserID]) {
		return EINVAL;
	}
	NSRecursiveLock *lock = [self catacombLock];
	[lock lock];
	int rc = _loadingUserCatalog ? EBUSY : [self verifyMesaCatalog];
	BK_TRACE("remove.user check=%#x", rc);
	struct fuxi_fp_delete_req req;
	memset(&req, 0, sizeof(req));
	req.mode = FUXI_FP_DELETE_ALL_UID;
	req.uid = uid;
	if (!rc && ioctl(_devFd, FUXI_FP_IOC_DELETE, &req) != 0) {
		rc = errno ?: EIO;
	}
	[lock unlock];
	return rc;
}

- (int)performDropUnlockTokenCommand
{
	(void)ioctl(_devFd, FUXI_FP_IOC_DROP_UNLOCK);
	return 0;
}

- (int)performDisplayStatusChangedCommand:(BOOL)on
{
	BK_TRACE("display on=%d", on);
	uint32_t val = on ? 1u : 0u;
	(void)ioctl(_devFd, FUXI_FP_IOC_DISPLAY_STATE, &val);
	return 0;
}

- (int)performForceBioLockoutCommand:(uint32_t)uid
{
	(void)uid;
	_bioLockedOut = YES;
	(void)ioctl(_devFd, FUXI_FP_IOC_DROP_UNLOCK);
	return 0;
}

- (int)performSaveBioLockoutRecordCommand:(NSMutableData *)buf
{
	if (buf != nil) {
		[buf setLength:0];
	}
	return 0;
}

- (int)performLoadBioLockoutRecordCommand:(NSData *)data
{
	(void)data;
	return 0;
}

- (int)performGetLastMatchEventCommand:(struct bkdm1_last_match_event *)outEvent
{
	if (outEvent != NULL) {
		memcpy(outEvent, &_lastMatch, sizeof(*outEvent));
	}
	return 0;
}

- (NSData *)pullAlignmentData
{
	uint8_t copy[BKDM1_ALIGNMENT_BYTES];
	pthread_mutex_lock(&_alignLock);
	memcpy(copy, _alignBuf, sizeof(copy));
	bkdm1_consume_alignment_new_node(_alignBuf);
	pthread_mutex_unlock(&_alignLock);
	return [NSData dataWithBytes:copy length:sizeof(copy)];
}

- (int)enrollContinue
{
	return 0;
}

- (void)waitForFingerReleaseWithSeq:(uint64_t)seq
{
	for (int i = 0; i < 400; i++) {
		if (atomic_load(&_activeSeq) != seq) {
			return;
		}
		struct fuxi_fp_status st;
		if (ioctl(_devFd, FUXI_FP_IOC_GET_STATUS, &st) != 0 ||
		    st.fod_down == 0 || st.panel_on == 0) {
			return;
		}
		usleep(25000);
	}
}

- (NSString *)nextDefaultFingerNameForUser:(uint32_t)uid
{
	NSArray *existing = [self identitiesOfUser:uid];
	for (uint32_t n = 1; n <= FUXI_FP_MAX_IDENTITIES; n++) {
		NSString *cand = [NSString stringWithFormat:@"Finger %u", n];
		BOOL taken = NO;
		for (BiometricKitIdentity *idObj in existing) {
			if ([idObj.name isEqualToString:cand]) {
				taken = YES;
				break;
			}
		}
		if (!taken) {
			return cand;
		}
	}
	return @"Finger";
}

/* On 23G90 the server appends the new operation before calling perform*.
 * switchToNextBioOperation: retires the oldest active operation and handles
 * its paused state. Superseding the hardware job alone leaves that head live. */
- (void)finishInterruptedOperation:(BiometricOperation *)op
{
	if (op == nil || [self activeBioOpsQueue].firstObject != op) {
		return;
	}
	if (op.status == 4) {
		uint32_t message = [op cancelledMessage];
		if (message != 0) {
			[self sendStatusMessage:message toClient:op.client];
		}
	}
	[self switchToNextBioOperation:YES];
}

- (void)activateDeviceOperation:(BiometricOperation *)op
{
	BiometricOperation *previous = _currentOp;
	_currentOp = op;
	if (previous != nil && previous != op) {
		BK_TRACE("queue.replace previous=%d status=%d next=%d", previous.type, previous.status, op.type);
		[self finishInterruptedOperation:previous];
	}
}

- (int)performEnrollCommand:(BiometricEnrollOperation *)op
{
	if (op == nil || op.userID != [self currentAccountUserID]) {
		return EINVAL;
	}
	int catalogRC = [self verifyMesaCatalog];
	if (catalogRC) {
		return catalogRC;
	}
	uint64_t seq = atomic_fetch_add(&_activeSeq, 1) + 1;
	BK_TRACE("enroll.command");
	(void)ioctl(_devFd, FUXI_FP_IOC_CANCEL);

	uint32_t uid = op.userID;
	NSUUID *uuid = [NSUUID UUID];
	NSString *fingerName = [self nextDefaultFingerNameForUser:uid];

	struct fuxi_fp_enroll_begin eb;
	memset(&eb, 0, sizeof(eb));
	eb.uid = uid;
	[uuid getUUIDBytes:eb.uuid];
	strlcpy(eb.name, fingerName.UTF8String ?: "Finger", sizeof(eb.name));
	if (ioctl(_devFd, FUXI_FP_IOC_ENROLL_BEGIN, &eb) != 0) {
		int err = errno ? errno : EIO;
		BK_TRACE("enroll.begin errno=%d", err);
		os_log_error(__osLog, "BKDM1: ENROLL_BEGIN failed errno=%d ta=%d", err, eb.ta_status);
		return err;
	}

	[self activateDeviceOperation:op];
	uint32_t slotId = eb.slot_id_out;
	pthread_mutex_lock(&_alignLock);
	bkdm1_build_alignment_packet(_alignBuf, 0, false);
	pthread_mutex_unlock(&_alignLock);

	BiometricKitXPCExportedClientObject *client = op.client;
	dispatch_queue_t cmdQ = [self cmdDispatchQueue] ?: dispatch_get_main_queue();

	dispatch_async(_hwQueue, ^{
		uint32_t completedSteps = 0;
		uint32_t alignNodes = 0;
		uint32_t totalSteps = 16;
		[self waitForFingerReleaseWithSeq:seq];
		if (atomic_load(&_activeSeq) == seq) {
			uint32_t status __unused = bkdm1_post_fod_hud(kAnnibaleFODHudReady);
			BK_TRACE("enroll.hud.ready rc=%u", status);
		}

		while (atomic_load(&_activeSeq) == seq) {
			uint32_t waitMs = 1000u;
			int wrc = ioctl(_devFd, FUXI_FP_IOC_WAIT_FINGER, &waitMs);
			if (atomic_load(&_activeSeq) != seq) {
				break;
			}
			if (wrc != 0) {
				if (errno == ETIMEDOUT || errno == EINTR) {
					continue;
				}
				break;
			}

			bkdm1_post_fod_hud(kAnnibaleFODHudPressed);
			dispatch_async(cmdQ, ^{
				if (atomic_load(&_activeSeq) == seq) {
					[self sendStatusMessage:kBKStatusFingerOn toClient:client];
				}
			});

			struct fuxi_fp_enroll_step es;
			memset(&es, 0, sizeof(es));
			es.timeout_ms = 2500u;
			es.wait_finger = 0u;
			int src = ioctl(_devFd, FUXI_FP_IOC_ENROLL_STEP, &es);
			if (atomic_load(&_activeSeq) != seq) {
				if (src == 0 && es.done != 0 && es.committed != 0) {
					dispatch_sync(cmdQ, ^{
						BK_TRACE("enroll.stale source=%llu done=1 ioctl=1", (unsigned long long)seq);
						(void)[self rollbackCommittedEnrollmentUUID:uuid forUser:uid];
					});
				}
				break;
			}
			if (src != 0) {
				int savedErr = errno;
				if (savedErr == ETIMEDOUT || savedErr == EAGAIN || savedErr == EINTR) {
					[self waitForFingerReleaseWithSeq:seq];
					if (atomic_load(&_activeSeq) == seq) {
						bkdm1_post_fod_hud(kAnnibaleFODHudReady);
					}
					dispatch_async(cmdQ, ^{
						if (atomic_load(&_activeSeq) == seq) {
							[self sendStatusMessage:kBKStatusFingerOff toClient:client];
						}
					});
					continue;
				}
				os_log_error(__osLog, "BKDM1: ENROLL_STEP failed errno=%d ta=%d", savedErr, es.ta_status);
				bkdm1_post_fod_hud(kAnnibaleFODHudHidden);
				dispatch_async(cmdQ, ^{
					if (atomic_load(&_activeSeq) == seq) {
						if (self->_currentOp == op) {
							self->_currentOp = nil;
						}
						[self sendStatusMessage:kBKStatusFingerOff toClient:client];
						[client enrollResult:nil details:nil];
						[self switchToNextBioOperation:YES];
					}
				});
				break;
			}

			BK_TRACE("enroll.step cap=%d remaining=%u total=%u", (int)es.capture_code,
			    (unsigned)es.steps_remaining, (unsigned)es.total_steps);
			if (es.total_steps > 0) {
				totalSteps = es.total_steps;
			}
			if (es.ta_status == 0 && (es.capture_code == 1 || es.capture_code == 2 || es.done)) {
				if (alignNodes < BKDM1_ALIGNMENT_MAX_NODES) {
					alignNodes++;
				}
				completedSteps++;
				if (es.total_steps > 0 && es.steps_remaining <= es.total_steps) {
					uint32_t fromTa = es.total_steps - es.steps_remaining;
					if (fromTa > completedSteps) {
						completedSteps = fromTa;
					}
				}
				bool isDone = (es.done != 0 && es.committed != 0);
				if (es.done) {
					BK_TRACE("enroll.done committed=%d", isDone);
				}
				pthread_mutex_lock(&_alignLock);
				bkdm1_build_alignment_packet(_alignBuf, alignNodes, false);
				pthread_mutex_unlock(&_alignLock);

				uint32_t progress = 255u;
				if (!isDone) {
					progress = (completedSteps * 240u) / (totalSteps ? totalSteps : 16u);
					if (progress < 12u) progress = 12u;
					if (progress > 245u) progress = 245u;
				}
				uint32_t msg = kBKStatusEnrollProgressBase + progress;
				if (!isDone) {
					dispatch_async(cmdQ, ^{
						if (atomic_load(&_activeSeq) != seq) {
							BK_TRACE("enroll.stale source=%llu done=0", (unsigned long long)seq);
							return;
						}
						[self sendStatusMessage:msg toClient:client];
					});
				} else {
					/* Firmware already committed this fresh UUID. Synchronize on cmdQ so
					 * cancel-after-commit or publish failure can safely roll back only it. */
					bkdm1_post_fod_hud(kAnnibaleFODHudHidden);
					dispatch_sync(cmdQ, ^{
						if (atomic_load(&_activeSeq) != seq) {
							BK_TRACE("enroll.stale source=%llu done=1", (unsigned long long)seq);
							(void)[self rollbackCommittedEnrollmentUUID:uuid forUser:uid];
							return;
						}
						if (self->_currentOp == op) {
							self->_currentOp = nil;
						}
						BiometricKitIdentity *ident = [BiometricKitIdentity biometricKitIdentity];
						if (ident == nil) {
							ident = [[BiometricKitIdentity alloc] init];
						}
						ident.uuid = uuid;
						ident.userID = uid;
						ident.type = 1;
						ident.attribute = 0;
						ident.entity = (int)slotId;
						ident.name = fingerName;
						ident.creationTime = [NSDate date];
						int rc = ident ? [self publishEnrolledIdentity:ident] : ENOMEM;
						if (rc) {
							BK_TRACE("enroll.failed rc=%#x", rc);
							os_log_error(__osLog, "BKDM1: enrollment catalog rc=%#x", rc);
							if (rc != EEXIST) {
								(void)[self rollbackCommittedEnrollmentUUID:uuid forUser:uid];
							}
							ident = nil;
						} else {
							[self sendStatusMessage:msg toClient:client];
						}
						[self sendStatusMessage:kBKStatusFingerOff toClient:client];
						BK_TRACE("enroll.callback");
						[client enrollResult:ident details:nil];
						BK_TRACE("enroll.callback.sent");
						[self switchToNextBioOperation:YES];
					});
					break;
				}
			} else {
				uint32_t rejMsg = kBKStatusCapturePartial;
				if (es.capture_code == -16) {
					rejMsg = kBKStatusScanTooShort;
				} else if (es.capture_code == -2 || es.capture_code == -5) {
					rejMsg = kBKStatusImageRejectedDirty;
				}
				dispatch_async(cmdQ, ^{
					if (atomic_load(&_activeSeq) == seq) {
						[self sendStatusMessage:rejMsg toClient:client];
					}
				});
			}
			[self waitForFingerReleaseWithSeq:seq];
			if (atomic_load(&_activeSeq) == seq) {
				bkdm1_post_fod_hud(kAnnibaleFODHudReady);
			}
			dispatch_async(cmdQ, ^{
				if (atomic_load(&_activeSeq) == seq) {
					[self sendStatusMessage:kBKStatusFingerOff toClient:client];
				}
			});
		}
		if (atomic_load(&_activeSeq) == seq) {
			bkdm1_post_fod_hud(kAnnibaleFODHudHidden);
			BK_TRACE("enroll.cleanup.cancel");
			(void)ioctl(_devFd, FUXI_FP_IOC_CANCEL);
		}
	});
	return 0;
}

- (int)performMatchCommand:(BiometricMatchOperation *)op
{
	if (op == nil) {
		return EINVAL;
	}
	uint64_t seq = atomic_fetch_add(&_activeSeq, 1) + 1;
	(void)ioctl(_devFd, FUXI_FP_IOC_CANCEL);

	[self activateDeviceOperation:op];
	uint32_t uid = op.userID;
	BOOL forUnlock = op.forUnlock;
	BOOL forCredentialSet = op.forCredentialSet;
	BOOL isExtend = (op == _extendEnrollOp) && !forUnlock && !forCredentialSet;
	BK_TRACE("match.command extend=%d unlock=%d credentialSet=%d", isExtend, forUnlock, forCredentialSet);
	BOOL stopOnSuccess = isExtend ? NO : (op.stopOnSuccess || forUnlock || forCredentialSet);
	BOOL noBioLockout = op.noBioLockout;
	NSData *acmData = [op.acmContext copy];
	NSData *selectedBlob = [op.selectedIdentitiesBlob copy];
	BiometricKitXPCExportedClientObject *client = op.client;
	dispatch_queue_t cmdQ = [self cmdDispatchQueue] ?: dispatch_get_main_queue();

	dispatch_async(_hwQueue, ^{
		if (atomic_load(&_activeSeq) != seq) {
			return;
		}
		int listRC = [self verifyMesaCatalog];
		uint32_t count = (uint32_t)[self identitiesCount];
		BK_TRACE("match.list source=%llu errno=%d count=%u", (unsigned long long)seq,
		    listRC, count);
		if (atomic_load(&_activeSeq) != seq) {
			return;
		}
		int warmRC = listRC ?: ENOENT;
		if (!listRC && count) {
			struct fuxi_fp_match_req warm = { .uid = uid, .wait_finger = 2u, .for_unlock = forUnlock };
			warmRC = ioctl(_devFd, FUXI_FP_IOC_MATCH, &warm) == 0 ? 0 : (errno ?: EIO);
			BK_TRACE("match.warm source=%llu errno=%d", (unsigned long long)seq, warmRC);
		}
		if (warmRC != 0) {
			dispatch_async(cmdQ, ^{
				if (atomic_load(&_activeSeq) == seq) {
					bkdm1_post_fod_hud(kAnnibaleFODHudHidden);
					(void)ioctl(_devFd, FUXI_FP_IOC_CANCEL);
					if (self->_currentOp == op) {
						self->_currentOp = nil;
					}
					[self switchToNextBioOperation:YES];
				}
			});
			return;
		}
		if (atomic_load(&_activeSeq) != seq) {
			return;
		}
		if (!forUnlock) {
			[self waitForFingerReleaseWithSeq:seq];
		}
		if (atomic_load(&_activeSeq) == seq) {
			uint32_t status __unused = bkdm1_post_fod_hud(kAnnibaleFODHudReady);
			BK_TRACE("match.hud.ready rc=%u", status);
		}

		uint32_t consecutivePartials = 0;
		while (atomic_load(&_activeSeq) == seq) {
			uint32_t waitMs = 1000u;
			int wrc = ioctl(_devFd, FUXI_FP_IOC_WAIT_FINGER, &waitMs);
			if (atomic_load(&_activeSeq) != seq) {
				BK_TRACE("match.wait.ended source=%llu errno=%d", (unsigned long long)seq,
				    wrc == 0 ? 0 : errno);
				break;
			}
			if (wrc != 0) {
				if (errno == ETIMEDOUT || errno == EINTR) {
					continue;
				}
				BK_TRACE("match.wait errno=%d", errno);
				break;
			}

			BK_TRACE("match.contact source=%llu", (unsigned long long)seq);
			bkdm1_post_fod_hud(kAnnibaleFODHudPressed);
			dispatch_async(cmdQ, ^{
				if (atomic_load(&_activeSeq) == seq) {
					BK_TRACE("match.fingerOn source=%llu", (unsigned long long)seq);
					[self sendStatusMessage:kBKStatusFingerOn toClient:client];
				}
			});

			struct fuxi_fp_match_req mr;
			memset(&mr, 0, sizeof(mr));
			mr.uid = uid;
			mr.timeout_ms = 2500u;
			mr.wait_finger = 0u;
			mr.for_unlock = (forUnlock && [self getEnabledForUnlock]) ? 1u : 0u;
			mr.for_credential_set = forCredentialSet ? 1u : 0u;
			if (acmData != nil && acmData.length > 0 && acmData.length <= FUXI_FP_MAX_ACM_CTX) {
				mr.acm_context_len = (uint32_t)acmData.length;
				memcpy(mr.acm_context, acmData.bytes, acmData.length);
			}
			BK_TRACE("match.submit source=%llu unlock=%d credentialSet=%d", (unsigned long long)seq,
			    !!mr.for_unlock, !!mr.for_credential_set);
			int mrc = ioctl(_devFd, FUXI_FP_IOC_MATCH, &mr);
			BK_TRACE("match.return source=%llu errno=%d ta=%d result=%d", (unsigned long long)seq,
			    mrc == 0 ? 0 : errno, (int)mr.ta_status, (int)mr.match_status);
			if (atomic_load(&_activeSeq) != seq) {
				break;
			}
			if (mrc != 0 && (errno == ETIMEDOUT || errno == EAGAIN || errno == EINTR)) {
				[self waitForFingerReleaseWithSeq:seq];
				if (atomic_load(&_activeSeq) == seq) {
					bkdm1_post_fod_hud(kAnnibaleFODHudReady);
				}
				dispatch_async(cmdQ, ^{
					if (atomic_load(&_activeSeq) == seq) {
						[self sendStatusMessage:kBKStatusFingerOff toClient:client];
					}
				});
				continue;
			}

			BOOL allowed = (mr.match_status == 1) &&
			    bkdm1_selected_blob_allows(selectedBlob, mr.matched.uid, mr.matched.uuid);
			BK_TRACE("match.dispatch accepted=%d stop=%d", allowed, stopOnSuccess);
			if (mr.match_status == 1 && allowed) {
				consecutivePartials = 0;
				__block BOOL shouldStop = stopOnSuccess;
				dispatch_sync(cmdQ, ^{
					if (atomic_load(&_activeSeq) != seq) {
						shouldStop = YES;
						return;
					}
					if (stopOnSuccess) {
						bkdm1_post_fod_hud(kAnnibaleFODHudHidden);
						if (self->_currentOp == op) {
							self->_currentOp = nil;
						}
						[self sendStatusMessage:kBKStatusFingerOff toClient:client];
					}
					_bioFailCount = 0;
					NSUUID *u = [[NSUUID alloc] initWithUUIDBytes:mr.matched.uuid];
					BiometricKitIdentity *ident = [self getIdentityObjectByUserID:mr.matched.uid UUID:u];
					if (ident != nil) {
						ident.matchCount += 1;
					}
					_lastMatch.time_ms = (uint64_t)([[NSDate date] timeIntervalSince1970] * 1000.0);
					_lastMatch.result = 1u;
					_lastMatch.ident.uid = mr.matched.uid;
					memcpy(_lastMatch.ident.uuid, mr.matched.uuid, 16);

					uint32_t sks = 0;
					[self performGetSKSLockStateCommand:mr.matched.uid outState:&sks];
					if (mr.bio_unlock_armed != 0) {
						(void)notify_post("com.fuxi.fp.unlock");
					}
					NSDictionary *details = @{
						@"BKMatchDetailLockoutState": @(sks),
						@"BKMatchDetailUnlocked": @(mr.bio_unlock_armed != 0),
						@"BKMatchDetailCredentialAdded": @(mr.acm_granted != 0),
						@"BKMatchDetailResultIgnored": @NO,
					};
					BK_TRACE("match.callback identityPresent=%d unlocked=%d credentialAdded=%d",
					    ident != nil, !!mr.bio_unlock_armed, !!mr.acm_granted);
					[client matchResult:ident details:details];
					if (stopOnSuccess) {
						[self switchToNextBioOperation:YES];
					}
				});
				if (shouldStop) {
					break;
				}
			} else if (mr.match_status < 0 || (mr.match_status == 1 && !allowed) ||
			    (isExtend && mrc == 0 && mr.match_status == 0)) {
				/*
				 * During Phase 2 ("调整握姿", isExtend == YES), edge/tip touches naturally
				 * cover only part of the ultrasonic die (match_status <= 0); delivering
				 * matchResult:nil triggers extendEnroll:hasUpdated:NO haptic + outer-ring
				 * progress. BiometricSupport owns the lockout policy.
				 */
				consecutivePartials = 0;
				__block BOOL lockedNow = NO;
				dispatch_sync(cmdQ, ^{
					if (atomic_load(&_activeSeq) != seq) {
						lockedNow = YES;
						return;
					}
					if (!noBioLockout) {
						_bioFailCount++;
						if (_bioFailCount >= 5u) {
							_bioLockedOut = YES;
							(void)ioctl(_devFd, FUXI_FP_IOC_DROP_UNLOCK);
							[self postGeneralLockoutStateNotification];
						}
					}
					_lastMatch.time_ms = (uint64_t)([[NSDate date] timeIntervalSince1970] * 1000.0);
					_lastMatch.result = 0u;
					memset(&_lastMatch.ident, 0, sizeof(_lastMatch.ident));

					uint32_t sks = 0;
					[self performGetSKSLockStateCommand:uid outState:&sks];
					lockedNow = !noBioLockout && bkdm1_sks_is_locked_out(sks);
					if (lockedNow) {
						if (self->_currentOp == op) {
							self->_currentOp = nil;
						}
						[self sendStatusMessage:kBKStatusFingerOff toClient:client];
					}
					NSDictionary *details = @{
						@"BKMatchDetailLockoutState": @(sks),
						@"BKMatchDetailUnlocked": @NO,
						@"BKMatchDetailCredentialAdded": @NO,
						@"BKMatchDetailResultIgnored": @NO,
					};
					BK_TRACE("match.callback identityPresent=0 lockedOut=%d", lockedNow);
					[client matchResult:nil details:details];
					if (lockedNow) {
						[self switchToNextBioOperation:YES];
					}
				});
				if (lockedNow) {
					break;
				}
			} else if (mr.match_status == 0 && ++consecutivePartials >= 5u) {
				consecutivePartials = 0;
				dispatch_async(cmdQ, ^{
					if (atomic_load(&_activeSeq) == seq) {
						[self sendStatusMessage:kBKStatusCapturePartial toClient:client];
					}
				});
			}
			[self waitForFingerReleaseWithSeq:seq];
			if (atomic_load(&_activeSeq) == seq) {
				bkdm1_post_fod_hud(kAnnibaleFODHudReady);
			}
			dispatch_async(cmdQ, ^{
				if (atomic_load(&_activeSeq) == seq) {
					[self sendStatusMessage:kBKStatusFingerOff toClient:client];
				}
			});
		}
		if (atomic_load(&_activeSeq) == seq) {
			BK_TRACE("match.cleanup source=%llu", (unsigned long long)seq);
			bkdm1_post_fod_hud(kAnnibaleFODHudHidden);
			(void)ioctl(_devFd, FUXI_FP_IOC_CANCEL);
		}
	});
	return 0;
}

- (int)performPresenceDetectCommand:(BiometricPresenceDetectOperation *)op
{
	if (op == nil) {
		return EINVAL;
	}
	uint64_t seq = atomic_fetch_add(&_activeSeq, 1) + 1;
	BK_TRACE("presence.command");
	(void)ioctl(_devFd, FUXI_FP_IOC_CANCEL);

	[self activateDeviceOperation:op];
	BiometricKitXPCExportedClientObject *client = op.client;
	dispatch_queue_t cmdQ = [self cmdDispatchQueue] ?: dispatch_get_main_queue();

	dispatch_async(_hwQueue, ^{
		while (atomic_load(&_activeSeq) == seq) {
			uint32_t waitMs = 1000u;
			int wrc = ioctl(_devFd, FUXI_FP_IOC_WAIT_FINGER, &waitMs);
			if (atomic_load(&_activeSeq) != seq) {
				break;
			}
			if (wrc == 0) {
				BK_TRACE("presence.contact source=%llu", (unsigned long long)seq);
				dispatch_async(cmdQ, ^{
					if (atomic_load(&_activeSeq) == seq) {
						if (self->_currentOp == op) {
							self->_currentOp = nil;
						}
						[self sendStatusMessage:kBKStatusFingerOn toClient:client];
						[self switchToNextBioOperation:YES];
					}
				});
				return;
			}
			if (errno != ETIMEDOUT && errno != EINTR) {
				break;
			}
		}
		BK_TRACE("presence.exit source=%llu", (unsigned long long)seq);
	});
	return 0;
}

- (int)performCancelCommand
{
	BK_TRACE("cancel.command type=%d status=%d", _currentOp.type, _currentOp.status);
	atomic_fetch_add(&_activeSeq, 1);
	bkdm1_post_fod_hud(kAnnibaleFODHudHidden);
	(void)ioctl(_devFd, FUXI_FP_IOC_CANCEL);

	BiometricOperation *op = _currentOp;
	if (op != nil && op.status == 4) {
		dispatch_queue_t cmdQ = [self cmdDispatchQueue] ?: dispatch_get_main_queue();
		dispatch_async(cmdQ, ^{
			if (self->_currentOp == op && op.status == 4) {
				self->_currentOp = nil;
				BK_TRACE("cancel.complete type=%d current=%d", op.type, [self runningBioOp] == op);
				[self finishInterruptedOperation:op];
			}
		});
	}
	return 0;
}

@end

static NSXPCListener *gMesaListener = nil;
static BiometricKitXPCServerMesa *gMesaServer = nil;
static dispatch_queue_t gMesaListenerQueue = nil;

__attribute__((visibility("default")))
int
BKDMInitialize(void)
{
	@autoreleasepool {
		os_log_t log = os_log_create("com.apple.BiometricKit", "Daemon-Mesa");
		if (log != nil) {
			__osLog = log;
			__osLogTrace = log;
		}
		(void)mkdir("/private/var/ngpu", 0755);
		(void)mkdir(BKDM1_FP_DIR, 0700);
		(void)chmod(BKDM1_FP_DIR, 0700);

		int fd = open(FUXI_FP_DEVICE, O_RDWR | O_CLOEXEC);
		if (fd < 0) {
			os_log_info(log ?: OS_LOG_DEFAULT, "BKDM1: %s unavailable (errno=%d), skipping Mesa",
			    FUXI_FP_DEVICE, errno);
			return ENODEV; /* 19: biometrickitd treats ENODEV as absent hardware without aborting */
		}

		NSXPCListener *(*initMach)(id, SEL, NSString *) =
		    (NSXPCListener *(*)(id, SEL, NSString *))objc_msgSend;
		gMesaListener = initMach([NSXPCListener alloc],
		    sel_registerName("initWithMachServiceName:"), @"com.apple.biometrickitd");
		if (gMesaListener == nil) {
			close(fd);
			return EINVAL;
		}
		gMesaServer = [[BiometricKitXPCServerMesa alloc] initWithDeviceFD:fd];
		if (gMesaServer == nil) {
			gMesaListener = nil;
			close(fd);
			return EINVAL;
		}
		gMesaListenerQueue = dispatch_queue_create("com.apple.biometrickitd.xpcListenerQueue",
		    DISPATCH_QUEUE_SERIAL);
		[gMesaListener setDelegate:gMesaServer];
		if ([gMesaListener respondsToSelector:@selector(_setQueue:)] && gMesaListenerQueue != nil) {
			[gMesaListener _setQueue:gMesaListenerQueue];
		}
		[gMesaListener resume];
		os_log_info(log ?: OS_LOG_DEFAULT, "BKDM1: Mesa Touch ID XPC listener active on com.apple.biometrickitd");
		return 0;
	}
}

__attribute__((visibility("default")))
void
BKDMTerminate(void)
{
	@autoreleasepool {
		if (gMesaListener != nil) {
			[gMesaListener invalidate];
			gMesaListener = nil;
		}
		if (gMesaServer != nil) {
			[gMesaServer shutdown];
			gMesaServer = nil;
		}
		gMesaListenerQueue = nil;
	}
}
