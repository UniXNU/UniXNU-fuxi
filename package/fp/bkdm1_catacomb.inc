/*
 * bkdm1_catacomb.inc - Persisted configuration, kernel identity sync, keybag
 * notifications, Catacomb metadata hooks, and ProtectedConfig methods for
 * BiometricKitXPCServerMesa. Included inside @implementation BiometricKitXPCServerMesa.
 */

- (void)loadPersistedConfig
{
	_userUnlockEnabled = 1;
	_userIdentEnabled = 1;
	_userLoginEnabled = 1;
	_userApplePayEnabled = 1;
	_sysBiometryEnabled = 1;
	_sysUnlockEnabled = 1;
	_sysIdentEnabled = 1;
	_sysLoginEnabled = 1;
	_sysUnlockLifetime = 30;
	_catacombUUID = [NSUUID UUID];
	_hasPersistedCatacombUUID = NO;
	memset(_persistedCatacombUUID, 0, sizeof(_persistedCatacombUUID));

	NSDictionary *dict = [NSDictionary dictionaryWithContentsOfFile:@BKDM1_PROTECTED_CFG_PLIST];
	if (![dict isKindOfClass:[NSDictionary class]]) {
		return;
	}
	NSNumber *v;
	if ((v = dict[@"userUnlock"]) != nil) _userUnlockEnabled = v.intValue;
	if ((v = dict[@"userIdent"]) != nil) _userIdentEnabled = v.intValue;
	if ((v = dict[@"userLogin"]) != nil) _userLoginEnabled = v.intValue;
	if ((v = dict[@"userPay"]) != nil) _userApplePayEnabled = v.intValue;
	if ((v = dict[@"sysBio"]) != nil) _sysBiometryEnabled = v.intValue;
	if ((v = dict[@"sysUnlock"]) != nil) _sysUnlockEnabled = v.intValue;
	if ((v = dict[@"sysIdent"]) != nil) _sysIdentEnabled = v.intValue;
	if ((v = dict[@"sysLogin"]) != nil) _sysLoginEnabled = v.intValue;
	if ((v = dict[@"sysLifetime"]) != nil) _sysUnlockLifetime = v.intValue;
	NSString *uuidStr = dict[@"catacombUUID"];
	if ([uuidStr isKindOfClass:[NSString class]]) {
		NSUUID *u = [[NSUUID alloc] initWithUUIDString:uuidStr];
		if (u != nil) {
			_catacombUUID = u;
			[_catacombUUID getUUIDBytes:_persistedCatacombUUID];
			_hasPersistedCatacombUUID = YES;
		}
	}
}

- (void)savePersistedConfig
{
	NSDictionary *dict = @{
		@"userUnlock": @(_userUnlockEnabled),
		@"userIdent": @(_userIdentEnabled),
		@"userLogin": @(_userLoginEnabled),
		@"userPay": @(_userApplePayEnabled),
		@"sysBio": @(_sysBiometryEnabled),
		@"sysUnlock": @(_sysUnlockEnabled),
		@"sysIdent": @(_sysIdentEnabled),
		@"sysLogin": @(_sysLoginEnabled),
		@"sysLifetime": @(_sysUnlockLifetime),
		@"catacombUUID": _catacombUUID.UUIDString ?: @"",
	};
	if ([dict writeToFile:@BKDM1_PROTECTED_CFG_PLIST atomically:YES]) {
		chmod(BKDM1_PROTECTED_CFG_PLIST, 0600);
		if (_catacombUUID != nil) {
			[_catacombUUID getUUIDBytes:_persistedCatacombUUID];
			_hasPersistedCatacombUUID = YES;
		}
	}
}

- (void)syncPersistedCatacombUUIDIfNeeded
{
	if (_catacombUUID == nil) {
		return;
	}
	uint8_t cur[16] = { 0 };
	[_catacombUUID getUUIDBytes:cur];
	if (bkdm1_catacomb_uuid_needs_persist(_hasPersistedCatacombUUID, _persistedCatacombUUID, cur)) {
		[self savePersistedConfig];
	}
}

/* The native synchronizer can delete unmatched identities in either store.
 * Reject incomplete or stale snapshots before it is allowed to reconcile them. */
- (int)verifyMesaCatalogAfterLoadIntoEmptyList:(BOOL)wasEmpty
{
	if (_catalogStartupError) {
		return _catalogStartupError;
	}
	NSRecursiveLock *lock = [self catacombLock];
	[lock lock];
	struct fuxi_fp_list list = { 0 };
	int rc = ioctl(_devFd, FUXI_FP_IOC_LIST, &list) == 0 ? 0 : (errno ?: EIO);
	uint64_t count = [super identitiesCount];
	/* First unlock reloads the archive even after a successful boot load.
	 * Only discard newly unarchived names when both the previous in-memory
	 * list and the successfully read index are empty. Nothing is saved here. */
	if (wasEmpty && !rc && list.count == 0 && count) {
		BK_TRACE("catalog.unbound archived=%llu driver=0", (unsigned long long)count);
		[super clearTemplateListForUser:[self currentAccountUserID]];
		count = [super identitiesCount];
	}
	if (!rc && (list.count > FUXI_FP_MAX_IDENTITIES || count != list.count)) {
		rc = ESTALE;
	}
	for (uint32_t i = 0; !rc && i < list.count; i++) {
		const struct fuxi_fp_identity_rec *rec = &list.items[i];
		NSUUID *uuid = [[NSUUID alloc] initWithUUIDBytes:rec->uuid];
		if (rec->uid != [self currentAccountUserID] || ![super getIdentityObjectByUserID:rec->uid UUID:uuid]) {
			rc = ESTALE;
		}
	}
	if (rc) {
		BK_TRACE("catalog.verify rc=%#x local=%llu driver=%u", rc, (unsigned long long)count, list.count);
	}
	[lock unlock];
	return rc;
}

- (int)verifyMesaCatalog
{
	return [self verifyMesaCatalogAfterLoadIntoEmptyList:NO];
}

- (int)syncTemplateListForUser:(uint32_t)uid
{
	NSRecursiveLock *lock = [self catacombLock];
	[lock lock];
	int rc = [self verifyMesaCatalog];
	if (!rc) {
		rc = [super syncTemplateListForUser:uid];
	}
	BK_TRACE("catalog.sync rc=%#x", rc);
	[lock unlock];
	return rc;
}

- (int)prepareMesaCatalog
{
	int rc = [self cacheAccessories];
	BK_TRACE("catalog.accessories rc=%#x", rc);
	if (rc) {
		return rc;
	}
	uint32_t uid = [self currentAccountUserID];
	int userFile = [self catalogFileStatus:[CatacombComponent componentForUserID:uid]];
	BK_TRACE("catalog.boot userFile=%d", userFile);
	if (userFile == 0) {
		rc = [self catalogFileStatus:[CatacombComponent masterComponent]];
		if (!rc) {
			rc = [self readCatacombState];
		}
		BK_TRACE("catalog.boot state=%#x", rc);
		if (!rc) {
			rc = [self checkCatacombForUser:uid];
		}
	} else if (userFile != ENOENT) {
		return userFile;
	}
	if (!rc) {
		rc = [self verifyMesaCatalog];
	}
	if (!rc && [self identitiesCount]) {
		rc = [self updatePropertiesOfIdentities];
	}
	if (!rc) {
		[self setTemplatesAtBoot:[self identitiesCount] != 0];
	}
	return rc;
}

- (void)registerKeybagNotifications
{
	_lockNotifyToken = -1;
	_passcodeNotifyToken = -1;
	dispatch_queue_t q = [self cmdDispatchQueue] ?: dispatch_get_main_queue();
	__unsafe_unretained BiometricKitXPCServerMesa *weakSelf = self;

	notify_register_dispatch("com.apple.mobile.keybagd.lock_status", &_lockNotifyToken, q, ^(int tok) {
		(void)tok;
		bool ok = false;
		uint32_t flags = bkdm1_query_aks_flags(&ok);
		if (ok && (flags & kAKSFlagLocked) == 0) {
			weakSelf->_bioFailCount = 0;
			if (weakSelf->_bioLockedOut) {
				weakSelf->_bioLockedOut = NO;
				[weakSelf postGeneralLockoutStateNotification];
			}
		}
	});
	notify_register_dispatch("com.apple.managedconfiguration.passcodechanged", &_passcodeNotifyToken, q, ^(int tok) {
		(void)tok;
		weakSelf->_bioFailCount = 0;
		weakSelf->_bioLockedOut = NO;
		(void)ioctl(weakSelf->_devFd, FUXI_FP_IOC_DROP_UNLOCK);
		[weakSelf postGeneralLockoutStateNotification];
	});
}

- (int)catalogFileStatus:(CatacombComponent *)component
{
	if (!component) {
		return EINVAL;
	}
	NSString *dir = [self catacomb].catacombDir;
	NSString *name = [self catacombFileNameForComponent:component];
	if (!dir.length || !name.length) {
		return EINVAL;
	}
	NSString *path = [dir stringByAppendingPathComponent:name];
	struct stat st;
	if (lstat(path.fileSystemRepresentation, &st) != 0) {
		return errno;
	}
	return S_ISREG(st.st_mode) && st.st_size > 0 ? 0 : EIO;
}

/* BiometricSupport clears the user's list before restoring it. Its array lock
 * alone allows a concurrent count to observe the gap between those two steps. */
- (uint64_t)identitiesCount
{
	NSRecursiveLock *lock = [self catacombLock];
	[lock lock];
	uint64_t count = [super identitiesCount];
	[lock unlock];
	return count;
}

- (NSArray *)identitiesOfUser:(uint32_t)uid
{
	NSRecursiveLock *lock = [self catacombLock];
	[lock lock];
	NSArray *identities = [super identitiesOfUser:uid];
	[lock unlock];
	BK_TRACE("catalog.lookup mobile=%d present=%d count=%lu", uid == 501u, identities != nil,
	    (unsigned long)identities.count);
	return identities;
}

- (int)performGetCatacombStateCommand:(NSMutableData *)buf
{
	if (buf == nil) {
		return EINVAL;
	}
	[buf setLength:0];
	CatacombComponent *master = [CatacombComponent masterComponent];
	CatacombComponent *user = [CatacombComponent componentForUserID:[self currentAccountUserID]];
	if (!master || !user) {
		return EIO;
	}
	for (CatacombComponent *component in @[master, user]) {
		int rc = [self catalogFileStatus:component];
		if (rc == ENOENT) {
			continue;
		}
		if (rc) {
			[buf setLength:0];
			return rc;
		}
		struct bkdm1_catacomb_state st = { .uid = component.userID, .state = kBKCatalogPresent };
		if (component == user) {
			NSRecursiveLock *lock = [self catacombLock];
			[lock lock];
			st.state |= _userCatalogFlags;
			[lock unlock];
		}
		[buf appendBytes:&st length:sizeof(st)];
	}
	return 0;
}

- (int)loadCatacombForUser:(uint32_t)uid
{
	NSRecursiveLock *lock = [self catacombLock];
	[lock lock];
	if (_catalogStartupError || (_userCatalogFlags & kBKCatalogDirty)) {
		[lock unlock];
		return _catalogStartupError ?: EBUSY;
	}
	BOOL wasEmpty = [super identitiesCount] == 0;
	if (!wasEmpty) {
		int current = [self verifyMesaCatalog];
		if (current) {
			[lock unlock];
			return current;
		}
	}
	_loadingUserCatalog = YES;
	int rc = [super loadCatacombForUser:uid];
	_loadingUserCatalog = NO;
	if (uid == [self currentAccountUserID]) {
		_userCatalogFlags &= ~kBKCatalogLoaded;
		if (!rc) {
			rc = [self verifyMesaCatalogAfterLoadIntoEmptyList:wasEmpty];
		}
		if (rc == 0) {
			_userCatalogFlags |= kBKCatalogLoaded;
			rc = [self readCatacombState];
			if (rc != 0) {
				_userCatalogFlags &= ~kBKCatalogLoaded;
			}
		}
	}
	BK_TRACE("catalog.load rc=%#x flags=%#x count=%llu", rc, _userCatalogFlags,
	    (unsigned long long)[super identitiesCount]);
	[lock unlock];
	return rc;
}

- (void)clearTemplateList
{
	NSRecursiveLock *lock = [self catacombLock];
	[lock lock];
	[super clearTemplateList];
	_userCatalogFlags = bkdm1_catalog_flags_on_clear(_userCatalogFlags);
	[lock unlock];
}

- (void)clearTemplateListForUser:(uint32_t)uid
{
	NSRecursiveLock *lock = [self catacombLock];
	[lock lock];
	[super clearTemplateListForUser:uid];
	if (uid == [self currentAccountUserID]) {
		_userCatalogFlags = bkdm1_catalog_flags_on_clear(_userCatalogFlags);
	}
	[lock unlock];
}

- (void)removeIdentityObject:(BiometricKitIdentity *)identity
{
	NSRecursiveLock *lock = [self catacombLock];
	[lock lock];
	uint64_t before = [super identitiesCount];
	[super removeIdentityObject:identity];
	if (identity.userID == [self currentAccountUserID] && [super identitiesCount] < before) {
		_userCatalogFlags |= kBKCatalogDirty;
	}
	[lock unlock];
}

/* A per-component confirmation can precede commitWrite. Publish the clean
 * state only after the whole native save has returned successfully. */
- (int)saveCatacombForComponents:(NSArray<CatacombComponent *> *)components
{
	if (_catalogStartupError) {
		return _catalogStartupError;
	}
	NSRecursiveLock *lock = [self catacombLock];
	[lock lock];
	CatacombComponent *user = [CatacombComponent componentForUserID:[self currentAccountUserID]];
	BOOL savingUser = components ? [components containsObject:user] : (_userCatalogFlags & kBKCatalogDirty) != 0;
	int rc = savingUser ? [self verifyMesaCatalog] : 0;
	if (!rc) {
		rc = [super saveCatacombForComponents:components];
	}
	if (savingUser && rc == 0) {
		rc = [self catalogFileStatus:user];
		if (rc == 0) {
			_userCatalogFlags = kBKCatalogLoaded;
			rc = [self readCatacombState];
		}
		if (rc != 0) {
			_userCatalogFlags = kBKCatalogDirty;
		}
	}
	BK_TRACE("catalog.write user=%d rc=%#x flags=%#x", savingUser, rc, _userCatalogFlags);
	[lock unlock];
	return rc;
}

- (int)publishEnrolledIdentity:(BiometricKitIdentity *)ident
{
	if (!ident.uuid || ident.userID != [self currentAccountUserID]) {
		return EINVAL;
	}
	NSRecursiveLock *lock = [self catacombLock];
	[lock lock];
	if ([super getIdentityObjectByUserID:ident.userID UUID:ident.uuid]) {
		[lock unlock];
		return EEXIST;
	}
	[self addIdentityObject:ident];
	int rc = [self verifyMesaCatalog];
	if (!rc) {
		rc = [self updatePropertiesOfIdentities];
	}
	BK_TRACE("enroll.properties rc=%#x identities=%llu", rc, (unsigned long long)[self identitiesCount]);
	if (!rc) {
		/* The generic save refreshes the file list first and drops a new user
		 * before the first archive exists. Explicitly save this user and master. */
		rc = [self saveCatacombForIdentity:ident];
		BK_TRACE("enroll.save rc=%#x", rc);
	}
	if (!rc) {
		rc = [self catalogFileStatus:[CatacombComponent masterComponent]];
	}
	if (!rc) {
		rc = [self catalogFileStatus:[CatacombComponent componentForUserID:ident.userID]];
	}
	if (!rc && ![self getIdentityObjectByUserID:ident.userID UUID:ident.uuid]) {
		rc = ENOENT;
	}
	if (!rc) {
		rc = [self verifyMesaCatalog];
	}
	BK_TRACE("enroll.catalog rc=%#x identities=%llu", rc, (unsigned long long)[self identitiesCount]);
#if BKDM1_TRACE
	if (!rc) {
		_lastPublishedUUID = ident.uuid;
	}
#endif
	if (rc) {
		[super removeIdentityObject:ident];
	}
	[lock unlock];
	if (rc) {
		return rc;
	}
	[self syncPersistedCatacombUUIDIfNeeded];
	[self updateEnrollmentChangedNotification:YES];
	return 0;
}

- (int)rollbackCommittedEnrollmentUUID:(NSUUID *)uuid forUser:(uint32_t)uid
{
	if (_catalogStartupError) {
		return _catalogStartupError;
	}
	if (uuid == nil || uid != [self currentAccountUserID]) {
		return EINVAL;
	}
	NSRecursiveLock *lock = [self catacombLock];
	[lock lock];
	struct fuxi_fp_list list = { 0 };
	int rc = ioctl(_devFd, FUXI_FP_IOC_LIST, &list) == 0 ? 0 : (errno ?: EIO);
	if (rc == 0) {
		NSArray *existing = [super identitiesOfUser:uid];
		if (existing.count > kBKPolicyMaxIdentities || list.count > kBKPolicyMaxIdentities) {
			rc = ESTALE;
		} else {
			uint8_t freshBytes[16] = { 0 };
			[uuid getUUIDBytes:freshBytes];
			struct bkdm1_policy_ident local[kBKPolicyMaxIdentities];
			struct bkdm1_policy_ident driver[kBKPolicyMaxIdentities];
			memset(local, 0, sizeof(local));
			memset(driver, 0, sizeof(driver));
			size_t localCount = 0;
			for (BiometricKitIdentity *obj in existing) {
				local[localCount].uid = obj.userID;
				[obj.uuid getUUIDBytes:local[localCount].uuid];
				localCount++;
			}
			for (uint32_t i = 0; i < list.count; i++) {
				driver[i].uid = list.items[i].uid;
				memcpy(driver[i].uuid, list.items[i].uuid, 16u);
			}
			if (!bkdm1_enroll_rollback_authorized(uid, freshBytes, local, localCount, driver, list.count)) {
				BK_TRACE("enroll.rollback.refused local=%zu driver=%u", localCount, list.count);
				rc = ESTALE;
			} else {
				struct fuxi_fp_delete_req req;
				memset(&req, 0, sizeof(req));
				req.mode = FUXI_FP_DELETE_BY_UUID;
				req.uid = uid;
				memcpy(req.uuid, freshBytes, sizeof(req.uuid));
				rc = ioctl(_devFd, FUXI_FP_IOC_DELETE, &req) == 0 ? 0 : (errno ?: EIO);
				BK_TRACE("enroll.rollback errno=%d", rc);
			}
		}
	}
	[lock unlock];
	return rc;
}

- (int)performGetCatacombGroupStateCommand:(NSMutableData *)buf
{
	if (buf != nil) {
		[buf setLength:0];
	}
	return 0;
}

- (int)performPrepareSaveCatacombCommand:(CatacombComponent *)comp outDataSize:(uint32_t *)outSize
{
	(void)comp;
	if (outSize != NULL) {
		*outSize = 16u;
	}
	return 0;
}

- (int)performCompleteSaveCatacombCommand:(CatacombComponent *)comp outBuffer:(NSMutableData *)buf
{
	(void)comp;
	if (buf != nil) {
		uint8_t uuidBytes[16];
		[_catacombUUID getUUIDBytes:uuidBytes];
		[buf setLength:0];
		[buf appendBytes:uuidBytes length:sizeof(uuidBytes)];
	}
	return 0;
}

- (int)performConfirmSaveCatacombCommand:(CatacombComponent *)comp
{
	(void)comp;
	return 0;
}

- (int)performNoCatacombCommand:(uint32_t)uid
{
	(void)uid;
	return 0;
}

- (int)performLoadCatacombCommand:(CatacombComponent *)comp inData:(NSData *)data
{
	(void)comp;
	if (data != nil && data.length == 16) {
		NSUUID *u = [[NSUUID alloc] initWithUUIDBytes:data.bytes];
		if (u != nil) {
			_catacombUUID = u;
			[self syncPersistedCatacombUUIDIfNeeded];
		}
	}
	return 0;
}

- (int)performGetCatacombUUIDCommand:(uint32_t)uid outUUID:(NSUUID **)outUUID
{
	(void)uid;
	if (outUUID != NULL) {
		*outUUID = _catacombUUID;
	}
	return 0;
}

- (int)performGetCatacombHashCommand:(uint32_t)uid outHash:(NSData **)outHash
{
	NSMutableData *identBuf = [NSMutableData data];
	int rc = [self performGetIdentitiesListCommand:uid outBuffer:identBuf];
	if (rc) {
		return rc;
	}
	uint8_t digest[CC_SHA256_DIGEST_LENGTH];
	CC_SHA256(identBuf.bytes, (CC_LONG)identBuf.length, digest);
	if (outHash != NULL) {
		*outHash = [NSData dataWithBytes:digest length:sizeof(digest)];
	}
	return 0;
}

- (int)performGetProtectedConfigCommand:(uint32_t)uid
                              outSetCfg:(UserProtectedConfig **)outSet
                        outEffectiveCfg:(UserProtectedConfig **)outEff
{
	(void)uid;
	UserProtectedConfig *setCfg = [[UserProtectedConfig alloc] init];
	setCfg.unlockEnabled = _userUnlockEnabled;
	setCfg.identificationEnabled = _userIdentEnabled;
	setCfg.loginEnabled = _userLoginEnabled;
	setCfg.applePayEnabled = _userApplePayEnabled;
	setCfg.attentionDetectionEnabled = 0;
	setCfg.periocularMatchEnabled = 0;

	UserProtectedConfig *effCfg = [[UserProtectedConfig alloc] init];
	effCfg.unlockEnabled = (_userUnlockEnabled != 0 && _sysUnlockEnabled != 0 && _sysBiometryEnabled != 0) ? 1 : 0;
	effCfg.identificationEnabled = (_userIdentEnabled != 0 && _sysIdentEnabled != 0 && _sysBiometryEnabled != 0) ? 1 : 0;
	effCfg.loginEnabled = (_userLoginEnabled != 0 && _sysLoginEnabled != 0 && _sysBiometryEnabled != 0) ? 1 : 0;
	effCfg.applePayEnabled = (_userApplePayEnabled != 0 && _sysBiometryEnabled != 0) ? 1 : 0;
	effCfg.attentionDetectionEnabled = 0;
	effCfg.periocularMatchEnabled = 0;

	if (outSet != NULL) *outSet = setCfg;
	if (outEff != NULL) *outEff = effCfg;
	return 0;
}

- (int)performGetSystemProtectedConfigCommand:(SystemProtectedConfig **)outCfg
{
	SystemProtectedConfig *cfg = [[SystemProtectedConfig alloc] init];
	cfg.biometryEnabled = _sysBiometryEnabled;
	cfg.unlockEnabled = _sysUnlockEnabled;
	cfg.identificationEnabled = _sysIdentEnabled;
	cfg.loginEnabled = _sysLoginEnabled;
	cfg.unlockTokenMaxLifetime = _sysUnlockLifetime;
	cfg.bioMatchLifespan = 30;
	cfg.passcodeInputLifespan = 30;
	cfg.periocularMatchEnabled = 0;
	if (outCfg != NULL) {
		*outCfg = cfg;
	}
	return 0;
}

- (int)performSetProtectedConfigCommand:(uint32_t)uid
                                    cfg:(UserProtectedConfig *)cfg
                               authData:(const void *)auth
{
	(void)uid;
	(void)auth;
	if (cfg != nil) {
		if (cfg.unlockEnabled >= 0) _userUnlockEnabled = cfg.unlockEnabled ? 1 : 0;
		if (cfg.identificationEnabled >= 0) _userIdentEnabled = cfg.identificationEnabled ? 1 : 0;
		if (cfg.loginEnabled >= 0) _userLoginEnabled = cfg.loginEnabled ? 1 : 0;
		if (cfg.applePayEnabled >= 0) _userApplePayEnabled = cfg.applePayEnabled ? 1 : 0;
		[self savePersistedConfig];
	}
	return 0;
}

- (int)performSetSystemProtectedConfigCommand:(SystemProtectedConfig *)cfg
                                     authData:(const void *)auth
{
	(void)auth;
	if (cfg != nil) {
		if (cfg.biometryEnabled >= 0) _sysBiometryEnabled = cfg.biometryEnabled ? 1 : 0;
		if (cfg.unlockEnabled >= 0) _sysUnlockEnabled = cfg.unlockEnabled ? 1 : 0;
		if (cfg.identificationEnabled >= 0) _sysIdentEnabled = cfg.identificationEnabled ? 1 : 0;
		if (cfg.loginEnabled >= 0) _sysLoginEnabled = cfg.loginEnabled ? 1 : 0;
		if (cfg.unlockTokenMaxLifetime > 0) _sysUnlockLifetime = cfg.unlockTokenMaxLifetime;
		[self savePersistedConfig];
	}
	return 0;
}
