/*
 * bkdm1_policy.h - Pure C11/C++17/ObjC policy helpers for /usr/lib/libBKDM1.dylib
 * (Mesa Touch ID plugin):
 *   1. 23G90 SKS lockout bitmask (including bit 9 = 0x200 Apple Pay availability).
 *   2. Exact rollback authorization after an enrolled identity commits to firmware
 *      but is superseded/cancelled or fails catalog publication.
 *   3. Catalog state flag transitions across BiometricSupport clearTemplateList.
 *   4. Catacomb UUID (pbioc) persistence sync check.
 *
 * Kept free of Objective-C/IOKit headers so host tests verify every transition
 * directly under ASan/UBSan in both C11 and C++17.
 */

#ifndef _BKDM1_POLICY_H_
#define _BKDM1_POLICY_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * 23G90 performGetSKSLockStateCommand:outState: device bitmask verified against:
 *   +[BKDevice lockoutState:fromDeviceLockoutState:error:]          (0x1cb05ddac)
 *   +[BKDevice extendedLockoutState:fromDeviceLockoutState:error:]  (0x1cb082d38)
 *   -[BiometricKitXPCServer updateExpressModeStateWithLockoutState:] (0x22950b3a4)
 *   -[LACBiometryHelper _lockoutErrorForExtendedState:userId:]      (0x1b238abd0)
 */
enum {
	kBKSKSStateUnavailable       = 0x000u,
	kBKSKSStatePasscodeLockout   = 0x002u, /* bit 1: extended |= 0x02 (passcode lockout) */
	kBKSKSStateBioLockout        = 0x004u, /* bit 2: extended |= 0x04 (biometry locked out) */
	kBKSKSStateUnlockAvailable   = 0x008u, /* bit 3: clears extended 0x10 (unlock token) */
	kBKSKSStateBeforeFirstUnlock = 0x010u, /* bit 4: extended |= 0x01 (before first unlock) */
	kBKSKSStateApplePayAvailable = 0x200u, /* bit 9: clears extended 0x20 (Apple Pay disabled) */
	kBKSKSStateHealthyDefault    = 0x208u, /* bit 3 | bit 9 */
};

/* MiniAppleKeyStore kAKSGetLockState (selector 0x07) flags (mirrors bkdm1_private.h). */
enum {
	kBKPolicyAKSFlagLocked       = 0x0001u,
	kBKPolicyAKSFlagNoPin        = 0x0002u,
	kBKPolicyAKSFlagBeenUnlocked = 0x0004u,
	kBKPolicyAKSFlagThreshold    = 0x0008u,
};

/* Catacomb state flags reported by performGetCatacombStateCommand: (mirrors bkdm1_private.h). */
enum {
	kBKPolicyCatalogPresent      = 0x1u,
	kBKPolicyCatalogLoaded       = 0x2u,
	kBKPolicyCatalogDirty        = 0x4u,
};

enum {
	kBKPolicyMaxIdentities       = 5u,
};

struct bkdm1_policy_ident {
	uint32_t uid;
	uint8_t  uuid[16];
};

static inline uint32_t
bkdm1_sks_lockout_state(bool queried, uint32_t aks_flags, uint64_t backoff,
    bool bio_locked_out, bool unlock_enabled, bool apple_pay_enabled)
{
	if (!queried || (aks_flags & kBKPolicyAKSFlagNoPin) != 0u) {
		return kBKSKSStateUnavailable;
	}
	if ((aks_flags & kBKPolicyAKSFlagBeenUnlocked) == 0u) {
		return kBKSKSStateBeforeFirstUnlock;
	}
	bool passcode_locked = (backoff != 0u) || ((aks_flags & kBKPolicyAKSFlagThreshold) != 0u);
	if (passcode_locked || bio_locked_out) {
		uint32_t mask = 0u;
		if (passcode_locked) {
			mask |= kBKSKSStatePasscodeLockout;
		}
		if (bio_locked_out) {
			mask |= kBKSKSStateBioLockout;
		}
		return mask;
	}
	uint32_t state = kBKSKSStateUnavailable;
	if (unlock_enabled) {
		state |= kBKSKSStateUnlockAvailable;
	}
	if (apple_pay_enabled) {
		state |= kBKSKSStateApplePayAvailable;
	}
	return state;
}

static inline bool
bkdm1_sks_is_locked_out(uint32_t sks_state)
{
	return (sks_state & (kBKSKSStatePasscodeLockout | kBKSKSStateBioLockout)) != 0u;
}

static inline bool
bkdm1_uuid_is_zero(const uint8_t uuid[16])
{
	if (uuid == NULL) {
		return true;
	}
	uint8_t acc = 0u;
	for (size_t i = 0; i < 16u; i++) {
		acc |= uuid[i];
	}
	return acc == 0u;
}

/*
 * Authorize a compensating FUXI_FP_DELETE_BY_UUID rollback for a freshly
 * generated enrollment UUID whose kernel ENROLL_STEP returned done && committed,
 * when either the operation was cancelled before delivery or catalog publication
 * failed (with rc != EEXIST).
 *
 * Preserves the strict catalog invariant: refuses any delete unless the driver
 * list equals (local_items union {fresh_uuid}) with exact 1-to-1 matching on all
 * pre-existing identities and expected_uid.
 */
static inline bool
bkdm1_enroll_rollback_authorized(uint32_t expected_uid,
    const uint8_t fresh_uuid[16],
    const struct bkdm1_policy_ident *local_items, size_t local_count,
    const struct bkdm1_policy_ident *driver_items, size_t driver_count)
{
	if (fresh_uuid == NULL || bkdm1_uuid_is_zero(fresh_uuid)) {
		return false;
	}
	if (driver_items == NULL || driver_count == 0u || driver_count > kBKPolicyMaxIdentities) {
		return false;
	}
	if (local_count > kBKPolicyMaxIdentities || (local_count > 0u && local_items == NULL)) {
		return false;
	}
	if (driver_count != local_count + 1u) {
		return false;
	}

	/* Fresh UUID must not already exist in the local catalog, and local entries must be distinct. */
	for (size_t i = 0; i < local_count; i++) {
		if (local_items[i].uid != expected_uid || bkdm1_uuid_is_zero(local_items[i].uuid)) {
			return false;
		}
		if (memcmp(local_items[i].uuid, fresh_uuid, 16u) == 0) {
			return false;
		}
		for (size_t j = i + 1u; j < local_count; j++) {
			if (memcmp(local_items[i].uuid, local_items[j].uuid, 16u) == 0) {
				return false;
			}
		}
	}

	bool local_matched[kBKPolicyMaxIdentities] = { false };
	size_t fresh_hits = 0u;

	for (size_t i = 0; i < driver_count; i++) {
		if (driver_items[i].uid != expected_uid) {
			return false;
		}
		if (memcmp(driver_items[i].uuid, fresh_uuid, 16u) == 0) {
			fresh_hits++;
			continue;
		}
		bool found = false;
		for (size_t j = 0; j < local_count; j++) {
			if (!local_matched[j] && memcmp(driver_items[i].uuid, local_items[j].uuid, 16u) == 0) {
				local_matched[j] = true;
				found = true;
				break;
			}
		}
		if (!found) {
			return false;
		}
	}
	if (fresh_hits != 1u) {
		return false;
	}
	for (size_t j = 0; j < local_count; j++) {
		if (!local_matched[j]) {
			return false;
		}
	}
	return true;
}

/*
 * BiometricKitXPCServer::loadCatacomb (0x22951181c) calls clearTemplateList
 * before loadCatacombForUser:. Clearing kBKPolicyCatalogLoaded drops reported
 * state from Present|Loaded (3) to Present (1), so a transient reload error
 * self-heals on the next checkCatacombForUser: instead of staying empty.
 * kBKPolicyCatalogDirty is preserved so an unsaved removal is not overwritten.
 */
static inline uint32_t
bkdm1_catalog_flags_on_clear(uint32_t current_flags)
{
	return current_flags & ~kBKPolicyCatalogLoaded;
}

/*
 * Decide whether protected_config.plist must be rewritten to persist the
 * active catacomb UUID (pbioc), preventing random UUID regeneration across
 * reboots before loadCatacombForUser: runs.
 */
static inline bool
bkdm1_catacomb_uuid_needs_persist(bool has_persisted_uuid,
    const uint8_t persisted_uuid[16], const uint8_t current_uuid[16])
{
	if (current_uuid == NULL || bkdm1_uuid_is_zero(current_uuid)) {
		return false;
	}
	if (!has_persisted_uuid || persisted_uuid == NULL) {
		return true;
	}
	return memcmp(persisted_uuid, current_uuid, 16u) != 0;
}

#ifdef __cplusplus
}
#endif

#endif /* _BKDM1_POLICY_H_ */
