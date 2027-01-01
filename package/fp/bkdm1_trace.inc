/* Diagnostic builds only. The 23G90 server owns the queue and all return values. */
#if BKDM1_TRACE

#include <stdarg.h>
#include <time.h>

#define BK_TRACE_FILE BKDM1_FP_DIR "/bkdm1.log"

static void
bkdm1_append_trace(const char *line, size_t size)
{
	int flags = O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK;
	int fd = open(BK_TRACE_FILE, flags, 0600);
	if (fd < 0) {
		return;
	}
	struct stat st;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_nlink != 1 ||
	    st.st_uid != geteuid() || (st.st_mode & 077) != 0) {
		close(fd);
		return;
	}
	if (st.st_size > 256 * 1024 - (off_t)size) {
		close(fd);
		if (rename(BK_TRACE_FILE, BK_TRACE_FILE ".1") != 0) {
			return;
		}
		fd = open(BK_TRACE_FILE, flags | O_EXCL, 0600);
		if (fd < 0) {
			return;
		}
	}
	(void)write(fd, line, size);
	close(fd);
}

static void bkdm1_trace(uint64_t seq, const char *format, ...) __attribute__((format(printf, 2, 3)));

static void
bkdm1_trace(uint64_t seq, const char *format, ...)
{
	int saved = errno;
	static dispatch_once_t once;
	static dispatch_queue_t writer;
	dispatch_once(&once, ^{
		writer = dispatch_queue_create("com.annibale.bkdm1.trace", DISPATCH_QUEUE_SERIAL);
	});
	/* Capture only scalar observations on the caller's queue. Disk I/O must not
	 * delay the transition between the enrollment callback and the next op. */
	struct { char text[224]; } line = { 0 };
	uint64_t ms = clock_gettime_nsec_np(CLOCK_UPTIME_RAW) / 1000000;
	int prefix = snprintf(line.text, sizeof(line.text), "%llu pid=%d seq=%llu ",
	    (unsigned long long)ms, getpid(), (unsigned long long)seq);
	if (prefix > 0 && (size_t)prefix < sizeof(line.text)) {
		va_list args;
		va_start(args, format);
		int len = vsnprintf(line.text + prefix, sizeof(line.text) - prefix, format, args);
		va_end(args);
		if (len > 0 && (size_t)len < sizeof(line.text) - prefix) {
			size_t size = (size_t)prefix + len + 1;
			line.text[size - 1] = '\n';
			dispatch_async(writer, ^{
				bkdm1_append_trace(line.text, size);
			});
		}
	}
	errno = saved;
}

#define BK_TRACE(...) bkdm1_trace(atomic_load(&_activeSeq), __VA_ARGS__)

- (int)match:(NSDictionary *)filter withOptions:(NSDictionary *)options withClient:(id)client
{
	BK_TRACE("match.request");
	int rc = [super match:filter withOptions:options withClient:client];
	BK_TRACE("match.reply rc=%#x", rc);
	return rc;
}

- (int)processBioOperation:(BiometricOperation *)op
{
	BK_TRACE("queue.in type=%d running=%d queued=%lu", op.type, [self runningBioOp].type,
	    (unsigned long)[self bioOpsQueue].count);
	int rc = [super processBioOperation:op];
	BK_TRACE("queue.out rc=%#x type=%d status=%d started=%d queued=%lu", rc, op.type,
	    op.status, [self runningBioOp] == op, (unsigned long)[self bioOpsQueue].count);
	return rc;
}

- (int)startBioOperation:(BiometricOperation *)op
{
	BK_TRACE("start.in type=%d status=%d", op.type, op.status);
	int rc = [super startBioOperation:op];
	BK_TRACE("start.out type=%d status=%d rc=%#x", op.type, op.status, rc);
	return rc;
}

- (int)startMatchOperation:(BiometricMatchOperation *)op
{
	BK_TRACE("match.start identities=%llu", (unsigned long long)[self identitiesCount]);
	int rc = [super startMatchOperation:op];
	BK_TRACE("match.started rc=%#x", rc);
	return rc;
}

- (int)checkCatacombForUser:(uint32_t)uid
{
	int rc = [super checkCatacombForUser:uid];
	BK_TRACE("catalog.check rc=%#x", rc);
	return rc;
}

- (void)switchToNextBioOperation:(BOOL)stopCurrent
{
	BK_TRACE("queue.switch stop=%d running=%d queued=%lu active=%lu", stopCurrent, [self runningBioOp].type,
	    (unsigned long)[self bioOpsQueue].count, (unsigned long)[self activeBioOpsQueue].count);
	[super switchToNextBioOperation:stopCurrent];
	BK_TRACE("queue.switched running=%d queued=%lu active=%lu", [self runningBioOp].type,
	    (unsigned long)[self bioOpsQueue].count, (unsigned long)[self activeBioOpsQueue].count);
}

- (int)cancelWithClient:(id)client
{
	BK_TRACE("cancel.request running=%d", [self runningBioOp].type);
	int rc = [super cancelWithClient:client];
	BK_TRACE("cancel.reply rc=%#x", rc);
	return rc;
}

- (int)removeIdentity:(id)identity withOptions:(NSDictionary *)options withClient:(id)client
{
	BK_TRACE("remove.request");
	int rc = [super removeIdentity:identity withOptions:options withClient:client];
	BK_TRACE("remove.reply rc=%#x identities=%llu", rc, (unsigned long long)[self identitiesCount]);
	return rc;
}

#else
#define BK_TRACE(...) ((void)0)
#endif
