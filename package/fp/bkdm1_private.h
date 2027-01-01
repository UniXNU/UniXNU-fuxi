/*
 * bkdm1_private.h - Private BiometricSupport / BiometricKit Objective-C declarations
 * and packed SEP wire structs for /usr/lib/libBKDM1.dylib (Mesa Touch ID plugin).
 */

#ifndef _BKDM1_PRIVATE_H_
#define _BKDM1_PRIVATE_H_

#ifdef __OBJC__
#import <Foundation/Foundation.h>
#endif
#include <dispatch/dispatch.h>
#include <notify.h>
#include <os/log.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

#define ANNIBALE_FOD_HUD_NOTIFY     "com.fuxi.fp.hud"
enum {
	kAnnibaleFODHudHidden       = 0u,
	kAnnibaleFODHudReady        = 1u,
	kAnnibaleFODHudPressed      = 2u,
};

/* BiometricKit statusMessage codes verified from 23G90 BiometricKitUI +[BKUIUtils nameForMessage:] @ 0x248a501e0. */
enum {
	kBKStatusFingerOn           = 63u,
	kBKStatusFingerOff          = 64u,
	kBKStatusScanTooShort       = 78u,
	kBKStatusCapturePartial     = 86u,
	kBKStatusImageRejectedDirty = 87u,
	kBKStatusEnrollProgressBase = 100u,
};

#include "bkdm1_policy.h"

/* 23G90 BKDevice converts the device mask to a separate client enum. A zero
 * mask reports an expired biometric session, including on a failed query. */
enum {
	kBKSessionUnavailable       = kBKSKSStateUnavailable,
	kBKLockoutPasscodeLockout   = kBKSKSStatePasscodeLockout,
	kBKLockoutBioLockout        = kBKSKSStateBioLockout,
	kBKSessionAvailable         = kBKSKSStateUnlockAvailable,
	kBKLockoutBeforeFirstUnlock = kBKSKSStateBeforeFirstUnlock,
	kBKSessionApplePayAvailable = kBKSKSStateApplePayAvailable,
};

/* MiniAppleKeyStore kAKSGetLockState (selector 0x07) output flags. */
enum {
	kAKSSelectorGetLockState    = 0x07u,
	kAKSFlagLocked              = kBKPolicyAKSFlagLocked,
	kAKSFlagNoPin               = kBKPolicyAKSFlagNoPin,
	kAKSFlagBeenUnlocked        = kBKPolicyAKSFlagBeenUnlocked,
	kAKSFlagThreshold           = kBKPolicyAKSFlagThreshold,
};

static inline uint32_t
bkdm1_session_state(bool queried, uint32_t flags, uint64_t backoff, bool lockedOut, bool enabled)
{
	return bkdm1_sks_lockout_state(queried, flags, backoff, lockedOut, enabled, enabled);
}

#ifdef __OBJC__
extern os_log_t __osLog;
extern os_log_t __osLogTrace;

@interface NSXPCListener (BiometricPrivate)
- (void)_setQueue:(dispatch_queue_t)queue;
@end

@interface BiometricKitIdentity : NSObject <NSSecureCoding, NSCopying>
+ (instancetype)biometricKitIdentity;
@property (nonatomic, strong) NSUUID *uuid;
@property (nonatomic, assign) uint32_t userID;
@property (nonatomic, assign) int type;
@property (nonatomic, assign) int attribute;
@property (nonatomic, assign) int entity;
@property (nonatomic, copy) NSString *name;
@property (nonatomic, strong) NSDate *creationTime;
@property (nonatomic, assign) int64_t matchCount;
@end

@interface BiometricKitXPCExportedClientObject : NSObject
- (void)enrollResult:(BiometricKitIdentity *)identity details:(NSDictionary *)details;
- (void)matchResult:(BiometricKitIdentity *)identity details:(NSDictionary *)details;
@end

@interface BiometricOperation : NSObject
@property (nonatomic, readonly) int type;
@property (nonatomic, assign) int status;
@property (nonatomic, strong) BiometricKitXPCExportedClientObject *client;
- (uint32_t)cancelledMessage;
@end

@interface BiometricEnrollOperation : BiometricOperation
@property (nonatomic, assign) uint32_t userID;
@end

@interface BiometricMatchOperation : BiometricOperation
@property (nonatomic, assign) uint32_t userID;
@property (nonatomic, strong) NSData *selectedIdentitiesBlob;
@property (nonatomic, assign) BOOL forUnlock;
@property (nonatomic, assign) BOOL forCredentialSet;
@property (nonatomic, assign) BOOL stopOnSuccess;
@property (nonatomic, assign) BOOL noBioLockout;
@property (nonatomic, strong) NSData *acmContext;
@end

@interface BiometricPresenceDetectOperation : BiometricOperation
@end

@interface UserProtectedConfig : NSObject
@property (nonatomic, assign) int unlockEnabled;
@property (nonatomic, assign) int identificationEnabled;
@property (nonatomic, assign) int loginEnabled;
@property (nonatomic, assign) int applePayEnabled;
@property (nonatomic, assign) int attentionDetectionEnabled;
@property (nonatomic, assign) int periocularMatchEnabled;
@end

@interface SystemProtectedConfig : NSObject
@property (nonatomic, assign) int biometryEnabled;
@property (nonatomic, assign) int unlockEnabled;
@property (nonatomic, assign) int identificationEnabled;
@property (nonatomic, assign) int loginEnabled;
@property (nonatomic, assign) int unlockTokenMaxLifetime;
@property (nonatomic, assign) int bioMatchLifespan;
@property (nonatomic, assign) int passcodeInputLifespan;
@property (nonatomic, assign) int periocularMatchEnabled;
@end

@interface BKCatacomb : NSObject
@property (nonatomic, readonly) NSString *catacombDir;
@end

@interface CatacombComponent : NSObject
+ (instancetype)masterComponent;
+ (instancetype)componentForUserID:(uint32_t)uid;
@property (nonatomic, readonly) uint32_t userID;
@end

@interface BiometricKitXPCServer : NSObject <NSXPCListenerDelegate>
- (dispatch_queue_t)cmdDispatchQueue;
- (NSArray<BiometricOperation *> *)activeBioOpsQueue;
#if BKDM1_TRACE
- (int)match:(NSDictionary *)filter withOptions:(NSDictionary *)options withClient:(id)client;
- (int)processBioOperation:(BiometricOperation *)op;
- (int)startBioOperation:(BiometricOperation *)op;
- (int)startMatchOperation:(BiometricMatchOperation *)op;
- (int)cancelWithClient:(id)client;
- (int)removeIdentity:(id)identity withOptions:(NSDictionary *)options withClient:(id)client;
- (BiometricOperation *)runningBioOp;
- (NSArray *)bioOpsQueue;
#endif
- (uint32_t)currentAccountUserID;
- (BOOL)hasMultipleUserAccounts;
- (int)initMatchOperation:(BiometricMatchOperation *)op
                   filter:(NSDictionary *)filter
                  options:(NSDictionary *)options
                   client:(id)client;
- (BKCatacomb *)catacomb;
- (NSRecursiveLock *)catacombLock;
- (int)readCatacombState;
- (int)checkCatacombForUser:(uint32_t)uid;
- (int)syncTemplateListForUser:(uint32_t)uid;
- (int)loadCatacombForUser:(uint32_t)uid;
- (void)clearTemplateList;
- (void)clearTemplateListForUser:(uint32_t)uid;
- (int)saveCatacombForComponents:(NSArray<CatacombComponent *> *)components;
- (int)cacheAccessories;
- (NSString *)catacombFileNameForComponent:(CatacombComponent *)component;
- (NSArray *)identitiesOfUser:(uint32_t)uid;
- (uint64_t)identitiesCount;
- (BiometricKitIdentity *)getIdentityObjectByUserID:(uint32_t)uid UUID:(NSUUID *)uuid;
- (void)addIdentityObject:(BiometricKitIdentity *)identity;
- (void)removeIdentityObject:(BiometricKitIdentity *)identity;
- (int)updatePropertiesOfIdentities;
- (int)saveCatacombForIdentity:(BiometricKitIdentity *)identity;
- (void)setTemplatesAtBoot:(BOOL)val;
- (void)sendStatusMessage:(uint32_t)msg toClient:(BiometricKitXPCExportedClientObject *)client;
- (void)switchToNextBioOperation:(BOOL)stopCurrent;
- (void)updateEnrollmentChangedNotification:(BOOL)enrolled;
- (void)postGeneralLockoutStateNotification;
@end
#endif /* __OBJC__ */

struct bkdm1_sep_ident {
	uint32_t uid;
	uint8_t  uuid[16];
} __attribute__((packed));

struct bkdm1_identity_record {
	struct bkdm1_sep_ident ident;
	uint32_t flags;
	uint8_t  reserved[16];
} __attribute__((packed));

enum {
	kBKCatalogPresent = 1u,
	kBKCatalogLoaded = 2u,
	kBKCatalogDirty = 4u,
};

struct bkdm1_catacomb_state {
	uint32_t uid;
	uint32_t state;
} __attribute__((packed));

struct bkdm1_last_match_event {
	uint64_t time_ms;
	uint8_t  result;
	uint8_t  pad[3];
	struct bkdm1_sep_ident ident;
} __attribute__((packed));

struct bkdm1_daemon_info {
	uint32_t version;
	uint32_t status;
	uint32_t max_templates;
	uint64_t sensor_id;
	uint8_t  flags[3];
} __attribute__((packed));

/*
 * BiometricKitXPCServer::initMatchOperation:filter:options:client: (0x229506c70)
 * encodes selectedIdentitiesBlob as: uint32_t count + struct bkdm1_sep_ident[count].
 */
static inline bool
bkdm1_selected_bytes_allow(const uint8_t *bytes, size_t len, uint32_t uid, const uint8_t uuid[16])
{
	if (bytes == NULL || len < sizeof(uint32_t) + sizeof(struct bkdm1_sep_ident)) {
		return true;
	}
	uint32_t hdr_count = 0;
	memcpy(&hdr_count, bytes, sizeof(hdr_count));
	size_t max_entries = (len - sizeof(uint32_t)) / sizeof(struct bkdm1_sep_ident);
	size_t count = hdr_count < max_entries ? (size_t)hdr_count : max_entries;
	if (count == 0) {
		return true;
	}
	for (size_t i = 0; i < count; i++) {
		struct bkdm1_sep_ident rec;
		memcpy(&rec, bytes + sizeof(uint32_t) + i * sizeof(rec), sizeof(rec));
		if ((rec.uid == uid || rec.uid == 0xffffffffu) &&
		    memcmp(rec.uuid, uuid, 16) == 0) {
			return true;
		}
	}
	return false;
}

#ifdef __OBJC__
static inline bool
bkdm1_selected_blob_allows(NSData *blob, uint32_t uid, const uint8_t uuid[16])
{
	if (blob == nil) {
		return true;
	}
	return bkdm1_selected_bytes_allow((const uint8_t *)blob.bytes, blob.length, uid, uuid);
}
#endif

static inline uint32_t
bkdm1_post_fod_hud(uint32_t state)
{
	static int s_tok = NOTIFY_TOKEN_INVALID;
	if (s_tok == NOTIFY_TOKEN_INVALID) {
		uint32_t rc = notify_register_check(ANNIBALE_FOD_HUD_NOTIFY, &s_tok);
		if (rc != NOTIFY_STATUS_OK) {
			s_tok = NOTIFY_TOKEN_INVALID;
			return rc;
		}
	}
	uint64_t packed = ((uint64_t)(uint32_t)getpid() << 32) | (uint64_t)(state & 0xffu);
	uint32_t set = notify_set_state(s_tok, packed);
	uint32_t post = notify_post(ANNIBALE_FOD_HUD_NOTIFY);
	return set == NOTIFY_STATUS_OK ? post : set;
}

#endif /* _BKDM1_PRIVATE_H_ */
