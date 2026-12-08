package in.codifi.clickhouse.logs;

import java.sql.Timestamp;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import in.codifi.clickhouse.logs.fallback.FallbackManager;
import in.codifi.clickhouse.logs.fallback.LogType;
import in.codifi.clickhouse.logs.model.AccessLogModel;
import in.codifi.clickhouse.logs.model.EmailLogModel;
import in.codifi.clickhouse.logs.model.OrderDetailModel;
import in.codifi.clickhouse.logs.model.RestAccessLogModel;
import in.codifi.clickhouse.logs.model.SmsLogModel;
import in.codifi.clickhouse.logs.model.UserLoginReportModel;

public class AccessLogBatchService {

    private static final Logger log = LoggerFactory.getLogger(AccessLogBatchService.class);

    private final AccessLogCache  cache;
    private final AccessLogWriter manager;
    private final int             batchSize;
    private final long            maxBatchBytes;
    private final long            retryBufferMaxBytes;
    private final String          database;
    private final long            maxQueueRows; // 0 = no cap
    private final FallbackManager fallback; // null = disabled → in-memory retry buffer only (pre-2.2 behaviour)

    public static final int DEFAULT_SHUTDOWN_TIMEOUT_SECONDS = 30;
    private static final int POOL_THREADS                  = 5;
    private static final long INTERRUPT_GRACE_MS            = 2_000L;
    private static final AtomicInteger INSTANCES            = new AtomicInteger();

    // Per instance: shutting down one logger must not affect another logger in the same JVM.
    private final ExecutorService          pool;
    private final ScheduledExecutorService scheduler;
    private final int                      shutdownTimeoutSeconds;

    // ---- shutdown state ----
    private final AtomicBoolean closing             = new AtomicBoolean(false); // shutdown() started (idempotency guard)
    private volatile boolean    queuesClosed        = false; // final flush took the queues; add*() now rejects
    private volatile boolean    retryClosed         = false; // final flush took the retry buffers
    private final AtomicBoolean warnedAddAfterClose = new AtomicBoolean(false);
    private final Set<FlushTask> activeTasks        = ConcurrentHashMap.newKeySet();
    // Used only by the thread running shutdown():
    private long    finalDeadlineNanos;
    private boolean finalClickHouseFailed;
    private boolean shutdownInterrupted;

    private final AtomicBoolean flushing            = new AtomicBoolean(false);
    private final AtomicBoolean flushingAccessLog    = new AtomicBoolean(false);
    private final AtomicBoolean flushingLoginReport  = new AtomicBoolean(false);
    private final AtomicBoolean flushingEmailLog     = new AtomicBoolean(false);
    private final AtomicBoolean flushingSmsLog       = new AtomicBoolean(false);
    private final AtomicBoolean flushingOrderDetail  = new AtomicBoolean(false);

    // Retry buffers (guarded by their own monitor)
    private final Deque<FailedBatch<RestAccessLogModel>>   restRetry        = new ArrayDeque<>();
    private final Deque<FailedBatch<AccessLogModel>>       accessRetry      = new ArrayDeque<>();
    private final Deque<FailedBatch<UserLoginReportModel>> loginReportRetry = new ArrayDeque<>();
    private final Deque<FailedBatch<EmailLogModel>>        emailRetry       = new ArrayDeque<>();
    private final Deque<FailedBatch<SmsLogModel>>          smsRetry         = new ArrayDeque<>();
    private final Deque<FailedBatch<OrderDetailModel>>     orderRetry       = new ArrayDeque<>();
    private long restRetryBytes        = 0L;
    private long accessRetryBytes      = 0L;
    private long loginReportRetryBytes = 0L;
    private long emailRetryBytes       = 0L;
    private long smsRetryBytes         = 0L;
    private long orderRetryBytes       = 0L;

    // ---- constructors ----

    public AccessLogBatchService(AccessLogCache cache, AccessLogWriter manager, int batchSize) {
        this(cache, manager, batchSize, 60);
    }

    public AccessLogBatchService(AccessLogCache cache, AccessLogWriter manager, int batchSize,
            int flushIntervalSeconds) {
        this(cache, manager, batchSize, flushIntervalSeconds, "logs_db", 10_000_000L, 50_000_000L);
    }

    public AccessLogBatchService(AccessLogCache cache, AccessLogWriter manager, int batchSize,
            int flushIntervalSeconds, String database, long maxBatchBytes, long retryBufferMaxBytes) {
        this(cache, manager, batchSize, flushIntervalSeconds, database, maxBatchBytes, retryBufferMaxBytes, null);
    }

    /**
     * @param fallback disk/S3 fallback for failed batches, or {@code null} to use only the
     *                 in-memory retry buffer. Rows the fallback cannot store still go to that buffer.
     */
    public AccessLogBatchService(AccessLogCache cache, AccessLogWriter manager, int batchSize,
            int flushIntervalSeconds, String database, long maxBatchBytes, long retryBufferMaxBytes,
            FallbackManager fallback) {
        this(cache, manager, batchSize, flushIntervalSeconds, database, maxBatchBytes, retryBufferMaxBytes,
                fallback, DEFAULT_SHUTDOWN_TIMEOUT_SECONDS);
    }

    /**
     * @param shutdownTimeoutSeconds total time {@link #shutdown()} may spend waiting for ClickHouse
     *                               (in-flight flushes plus the final flush). Once it is used up,
     *                               remaining rows go to the fallback store, or are reported at ERROR
     *                               when fallback is disabled. Values below 1 default to 30.
     */
    public AccessLogBatchService(AccessLogCache cache, AccessLogWriter manager, int batchSize,
            int flushIntervalSeconds, String database, long maxBatchBytes, long retryBufferMaxBytes,
            FallbackManager fallback, int shutdownTimeoutSeconds) {
        this(cache, manager, batchSize, flushIntervalSeconds, database, maxBatchBytes, retryBufferMaxBytes,
                fallback, shutdownTimeoutSeconds, 0L);
    }

    /**
     * @param maxQueueRows when &gt; 0 and a fallback exists, a queue reaching this size is spilled
     *                     to the fallback store instead of growing. 0 = no cap.
     */
    public AccessLogBatchService(AccessLogCache cache, AccessLogWriter manager, int batchSize,
            int flushIntervalSeconds, String database, long maxBatchBytes, long retryBufferMaxBytes,
            FallbackManager fallback, int shutdownTimeoutSeconds, long maxQueueRows) {
        if (maxQueueRows > 0 && fallback == null) {
            log.warn("clickhouse.max.queue.rows={} ignored: fallback store could not be started", maxQueueRows);
            maxQueueRows = 0L;
        }
        if (maxQueueRows > 0 && maxQueueRows < 2L * batchSize) {
            log.warn("clickhouse.max.queue.rows={} is below 2x batch size; using {}", maxQueueRows, 2L * batchSize);
            maxQueueRows = 2L * batchSize;
        }
        this.maxQueueRows = maxQueueRows;
        if (shutdownTimeoutSeconds < 1) {
            log.warn("shutdownTimeoutSeconds ({}) is invalid; defaulting to {}",
                    shutdownTimeoutSeconds, DEFAULT_SHUTDOWN_TIMEOUT_SECONDS);
            shutdownTimeoutSeconds = DEFAULT_SHUTDOWN_TIMEOUT_SECONDS;
        }
        this.shutdownTimeoutSeconds = shutdownTimeoutSeconds;

        int instance = INSTANCES.incrementAndGet();
        AtomicInteger workerNo = new AtomicInteger();
        // Non-daemon, as before (Executors default), so in-flight inserts are not cut by JVM exit.
        this.pool = Executors.newFixedThreadPool(POOL_THREADS,
                r -> new Thread(r, "clickhouse-flush-worker-" + instance + "-" + workerNo.incrementAndGet()));

        this.cache               = cache;
        this.manager             = manager;
        this.batchSize           = batchSize;
        this.maxBatchBytes       = maxBatchBytes;
        this.retryBufferMaxBytes = retryBufferMaxBytes;
        this.database            = database;
        this.fallback            = fallback;

        this.scheduler = Executors.newScheduledThreadPool(1, r -> {
            Thread t = new Thread(r, "clickhouse-flush-scheduler");
            t.setDaemon(true);
            return t;
        });

        scheduler.scheduleAtFixedRate(this::scheduledFlush,
                flushIntervalSeconds, flushIntervalSeconds, TimeUnit.SECONDS);
        scheduler.scheduleAtFixedRate(this::scheduledFlushAccessLog,
                flushIntervalSeconds, flushIntervalSeconds, TimeUnit.SECONDS);
        scheduler.scheduleAtFixedRate(this::scheduledFlushLoginReport,
                flushIntervalSeconds, flushIntervalSeconds, TimeUnit.SECONDS);
        scheduler.scheduleAtFixedRate(this::scheduledFlushEmailLog,
                flushIntervalSeconds, flushIntervalSeconds, TimeUnit.SECONDS);
        scheduler.scheduleAtFixedRate(this::scheduledFlushSmsLog,
                flushIntervalSeconds, flushIntervalSeconds, TimeUnit.SECONDS);
        scheduler.scheduleAtFixedRate(this::scheduledFlushOrderDetail,
                flushIntervalSeconds, flushIntervalSeconds, TimeUnit.SECONDS);
    }

    // ---- public add ----

    public void add(RestAccessLogModel model) {
        if (model.getInTime() == null) model.setInTime(new Timestamp(System.currentTimeMillis()));

        long entryBytes = estimateBytes(model.getReqBody(), model.getResBody());
        boolean shouldFlush;
        List<RestAccessLogModel> overflow = null;
        long overflowBytes = 0L;
        synchronized (cache) {
            if (queuesClosed) { rejectAfterShutdown(); return; }
            cache.getBatchList().add(model);
            cache.restQueueBytes += entryBytes;
            shouldFlush = cache.getBatchList().size() >= batchSize
                    || cache.restQueueBytes >= maxBatchBytes;
            if (maxQueueRows > 0 && cache.getBatchList().size() >= maxQueueRows) {
                overflow = new ArrayList<>(cache.getBatchList());
                overflowBytes = cache.restQueueBytes;
                cache.getBatchList().clear();
                cache.restQueueBytes = 0L;
                shouldFlush = false;
            }
        }
        if (shouldFlush) flush();
        if (overflow != null) spill(LogType.REST, overflow, overflowBytes, this::addToRestRetry, AccessLogBatchService::restBytes);
    }

    public void addAccessLog(AccessLogModel model) {
        if (model.getInTime() == null) model.setInTime(new Timestamp(System.currentTimeMillis()));

        long entryBytes = estimateBytes(model.getReqBody(), model.getResBody());
        boolean shouldFlush;
        List<AccessLogModel> overflow = null;
        long overflowBytes = 0L;
        synchronized (cache) {
            if (queuesClosed) { rejectAfterShutdown(); return; }
            cache.getAccessLogBatchList().add(model);
            cache.accessQueueBytes += entryBytes;
            shouldFlush = cache.getAccessLogBatchList().size() >= batchSize
                    || cache.accessQueueBytes >= maxBatchBytes;
            if (maxQueueRows > 0 && cache.getAccessLogBatchList().size() >= maxQueueRows) {
                overflow = new ArrayList<>(cache.getAccessLogBatchList());
                overflowBytes = cache.accessQueueBytes;
                cache.getAccessLogBatchList().clear();
                cache.accessQueueBytes = 0L;
                shouldFlush = false;
            }
        }
        if (shouldFlush) flushAccessLog();
        if (overflow != null) spill(LogType.ACCESS, overflow, overflowBytes, this::addToAccessRetry, AccessLogBatchService::accessBytes);
    }

    public void addLoginReport(UserLoginReportModel model) {
        long entryBytes = estimateLoginReportBytes(model);
        boolean shouldFlush;
        List<UserLoginReportModel> overflow = null;
        long overflowBytes = 0L;
        synchronized (cache) {
            if (queuesClosed) { rejectAfterShutdown(); return; }
            cache.getLoginReportBatchList().add(model);
            cache.loginReportQueueBytes += entryBytes;
            shouldFlush = cache.getLoginReportBatchList().size() >= batchSize
                    || cache.loginReportQueueBytes >= maxBatchBytes;
            if (maxQueueRows > 0 && cache.getLoginReportBatchList().size() >= maxQueueRows) {
                overflow = new ArrayList<>(cache.getLoginReportBatchList());
                overflowBytes = cache.loginReportQueueBytes;
                cache.getLoginReportBatchList().clear();
                cache.loginReportQueueBytes = 0L;
                shouldFlush = false;
            }
        }
        if (shouldFlush) flushLoginReport();
        if (overflow != null) spill(LogType.LOGIN, overflow, overflowBytes, this::addToLoginReportRetry, AccessLogBatchService::loginReportBytes);
    }

    public void addEmailLog(EmailLogModel model) {
        long entryBytes = estimateEmailLogBytes(model);
        boolean shouldFlush;
        List<EmailLogModel> overflow = null;
        long overflowBytes = 0L;
        synchronized (cache) {
            if (queuesClosed) { rejectAfterShutdown(); return; }
            cache.getEmailLogBatchList().add(model);
            cache.emailQueueBytes += entryBytes;
            shouldFlush = cache.getEmailLogBatchList().size() >= batchSize
                    || cache.emailQueueBytes >= maxBatchBytes;
            if (maxQueueRows > 0 && cache.getEmailLogBatchList().size() >= maxQueueRows) {
                overflow = new ArrayList<>(cache.getEmailLogBatchList());
                overflowBytes = cache.emailQueueBytes;
                cache.getEmailLogBatchList().clear();
                cache.emailQueueBytes = 0L;
                shouldFlush = false;
            }
        }
        if (shouldFlush) flushEmailLog();
        if (overflow != null) spill(LogType.EMAIL, overflow, overflowBytes, this::addToEmailRetry, AccessLogBatchService::emailLogBytes);
    }

    public void addSmsLog(SmsLogModel model) {
        long entryBytes = estimateSmsLogBytes(model);
        boolean shouldFlush;
        List<SmsLogModel> overflow = null;
        long overflowBytes = 0L;
        synchronized (cache) {
            if (queuesClosed) { rejectAfterShutdown(); return; }
            cache.getSmsLogBatchList().add(model);
            cache.smsQueueBytes += entryBytes;
            shouldFlush = cache.getSmsLogBatchList().size() >= batchSize
                    || cache.smsQueueBytes >= maxBatchBytes;
            if (maxQueueRows > 0 && cache.getSmsLogBatchList().size() >= maxQueueRows) {
                overflow = new ArrayList<>(cache.getSmsLogBatchList());
                overflowBytes = cache.smsQueueBytes;
                cache.getSmsLogBatchList().clear();
                cache.smsQueueBytes = 0L;
                shouldFlush = false;
            }
        }
        if (shouldFlush) flushSmsLog();
        if (overflow != null) spill(LogType.SMS, overflow, overflowBytes, this::addToSmsRetry, AccessLogBatchService::smsLogBytes);
    }

    public void addOrderDetail(OrderDetailModel model) {
        long entryBytes = estimateOrderDetailBytes(model);
        boolean shouldFlush;
        List<OrderDetailModel> overflow = null;
        long overflowBytes = 0L;
        synchronized (cache) {
            if (queuesClosed) { rejectAfterShutdown(); return; }
            cache.getOrderDetailBatchList().add(model);
            cache.orderQueueBytes += entryBytes;
            shouldFlush = cache.getOrderDetailBatchList().size() >= batchSize
                    || cache.orderQueueBytes >= maxBatchBytes;
            if (maxQueueRows > 0 && cache.getOrderDetailBatchList().size() >= maxQueueRows) {
                overflow = new ArrayList<>(cache.getOrderDetailBatchList());
                overflowBytes = cache.orderQueueBytes;
                cache.getOrderDetailBatchList().clear();
                cache.orderQueueBytes = 0L;
                shouldFlush = false;
            }
        }
        if (shouldFlush) flushOrderDetail();
        if (overflow != null) spill(LogType.ORDER, overflow, overflowBytes, this::addToOrderRetry, AccessLogBatchService::orderDetailBytes);
    }

    /**
     * Queue reached {@code maxQueueRows}: write it straight to the fallback store (off the caller's
     * thread) so memory stays bounded and nothing is lost. Rows the store can't take go to the
     * in-memory retry buffer, exactly like a failed flush.
     */
    private <T> void spill(LogType type, List<T> rows, long bytes,
            java.util.function.BiConsumer<List<T>, Long> retry, java.util.function.ToLongFunction<List<T>> sizer) {
        log.warn("{} queue reached max.queue.rows ({}) — moving {} rows to fallback", type.dir(), maxQueueRows, rows.size());
        try {
            pool.execute(() -> {
                try {
                    List<T> left = fallback.offer(type, rows);
                    if (!left.isEmpty()) retry.accept(left, left == rows ? bytes : sizer.applyAsLong(left));
                } catch (Throwable t) {
                    retry.accept(rows, bytes);
                }
            });
        } catch (RuntimeException rejected) { // pool already shut down
            retry.accept(rows, bytes);
        }
    }

    // ---- flush: REST access log ----

    public void flush() {
        if (closing.get()) return; // shutdown() flushes everything synchronously
        if (!flushing.compareAndSet(false, true)) return;

        List<RestAccessLogModel> copy;
        long copyBytes;
        synchronized (cache) {
            List<RestAccessLogModel> list = cache.getBatchList();
            if (list.isEmpty()) {
                flushing.set(false);
                return;
            }
            copy = new ArrayList<>(list);
            copyBytes = cache.restQueueBytes;
            list.clear();
            cache.restQueueBytes = 0L;
        }

        submit(LogType.REST, copy, copyBytes, flushing, () -> {
            try {
                drainRestRetry();
                manager.insertRestAccessLogBatch(restTable(), copy);
            } catch (Exception e) {
                if (fallback == null) {
                    log.error("flush() failed — buffering {} REST entries ({} bytes) ({})",
                            copy.size(), copyBytes, AccessLogWriter.errorType(e));
                    addToRestRetry(copy, copyBytes);
                } else {
                    log.error("flush() failed — routing {} REST entries ({} bytes) to fallback ({})",
                            copy.size(), copyBytes, AccessLogWriter.errorType(e));
                    fallback.logOutageRows(LogType.REST, copy);
                    List<RestAccessLogModel> left = fallback.offer(LogType.REST, copy);
                    if (!left.isEmpty()) addToRestRetry(left, left == copy ? copyBytes : restBytes(left));
                }
            } finally {
                flushing.set(false);
            }
        });
    }

    // ---- flush: access log ----

    public void flushAccessLog() {
        if (closing.get()) return; // shutdown() flushes everything synchronously
        if (!flushingAccessLog.compareAndSet(false, true)) return;

        List<AccessLogModel> copy;
        long copyBytes;
        synchronized (cache) {
            List<AccessLogModel> list = cache.getAccessLogBatchList();
            if (list.isEmpty()) {
                flushingAccessLog.set(false);
                return;
            }
            copy = new ArrayList<>(list);
            copyBytes = cache.accessQueueBytes;
            list.clear();
            cache.accessQueueBytes = 0L;
        }

        submit(LogType.ACCESS, copy, copyBytes, flushingAccessLog, () -> {
            try {
                drainAccessRetry();
                manager.insertAccessLogBatch(accessTable(), copy);
            } catch (Exception e) {
                if (fallback == null) {
                    log.error("flushAccessLog() failed — buffering {} access entries ({} bytes) ({})",
                            copy.size(), copyBytes, AccessLogWriter.errorType(e));
                    addToAccessRetry(copy, copyBytes);
                } else {
                    log.error("flushAccessLog() failed — routing {} access entries ({} bytes) to fallback ({})",
                            copy.size(), copyBytes, AccessLogWriter.errorType(e));
                    fallback.logOutageRows(LogType.ACCESS, copy);
                    List<AccessLogModel> left = fallback.offer(LogType.ACCESS, copy);
                    if (!left.isEmpty()) addToAccessRetry(left, left == copy ? copyBytes : accessBytes(left));
                }
            } finally {
                flushingAccessLog.set(false);
            }
        });
    }

    // ---- flush: login report ----

    public void flushLoginReport() {
        if (closing.get()) return; // shutdown() flushes everything synchronously
        if (!flushingLoginReport.compareAndSet(false, true)) return;

        List<UserLoginReportModel> copy;
        long copyBytes;
        synchronized (cache) {
            List<UserLoginReportModel> list = cache.getLoginReportBatchList();
            if (list.isEmpty()) {
                flushingLoginReport.set(false);
                return;
            }
            copy = new ArrayList<>(list);
            copyBytes = cache.loginReportQueueBytes;
            list.clear();
            cache.loginReportQueueBytes = 0L;
        }

        submit(LogType.LOGIN, copy, copyBytes, flushingLoginReport, () -> {
            try {
                drainLoginReportRetry();
                manager.insertLoginReportBatch(loginReportTable(), copy);
            } catch (Exception e) {
                if (fallback == null) {
                    log.error("flushLoginReport() failed — buffering {} login-report entries ({} bytes) ({})",
                            copy.size(), copyBytes, AccessLogWriter.errorType(e));
                    addToLoginReportRetry(copy, copyBytes);
                } else {
                    // Login report is never written to the per-row outage INFO stream.
                    log.error("flushLoginReport() failed — routing {} login-report entries ({} bytes) to fallback ({})",
                            copy.size(), copyBytes, AccessLogWriter.errorType(e));
                    List<UserLoginReportModel> left = fallback.offer(LogType.LOGIN, copy);
                    if (!left.isEmpty()) addToLoginReportRetry(left, left == copy ? copyBytes : loginReportBytes(left));
                }
            } finally {
                flushingLoginReport.set(false);
            }
        });
    }

    // ---- flush: email log ----

    public void flushEmailLog() {
        if (closing.get()) return; // shutdown() flushes everything synchronously
        if (!flushingEmailLog.compareAndSet(false, true)) return;

        List<EmailLogModel> copy;
        long copyBytes;
        synchronized (cache) {
            List<EmailLogModel> list = cache.getEmailLogBatchList();
            if (list.isEmpty()) {
                flushingEmailLog.set(false);
                return;
            }
            copy = new ArrayList<>(list);
            copyBytes = cache.emailQueueBytes;
            list.clear();
            cache.emailQueueBytes = 0L;
        }

        submit(LogType.EMAIL, copy, copyBytes, flushingEmailLog, () -> {
            try {
                drainEmailRetry();
                manager.insertEmailLogBatch(emailLogTable(), copy);
            } catch (Exception e) {
                if (fallback == null) {
                    log.error("flushEmailLog() failed — buffering {} email entries ({} bytes) ({})",
                            copy.size(), copyBytes, AccessLogWriter.errorType(e));
                    addToEmailRetry(copy, copyBytes);
                } else {
                    // Email log is never written to the per-row outage INFO stream.
                    log.error("flushEmailLog() failed — routing {} email entries ({} bytes) to fallback ({})",
                            copy.size(), copyBytes, AccessLogWriter.errorType(e));
                    List<EmailLogModel> left = fallback.offer(LogType.EMAIL, copy);
                    if (!left.isEmpty()) addToEmailRetry(left, left == copy ? copyBytes : emailLogBytes(left));
                }
            } finally {
                flushingEmailLog.set(false);
            }
        });
    }

    // ---- flush: sms log ----

    public void flushSmsLog() {
        if (closing.get()) return; // shutdown() flushes everything synchronously
        if (!flushingSmsLog.compareAndSet(false, true)) return;

        List<SmsLogModel> copy;
        long copyBytes;
        synchronized (cache) {
            List<SmsLogModel> list = cache.getSmsLogBatchList();
            if (list.isEmpty()) {
                flushingSmsLog.set(false);
                return;
            }
            copy = new ArrayList<>(list);
            copyBytes = cache.smsQueueBytes;
            list.clear();
            cache.smsQueueBytes = 0L;
        }

        submit(LogType.SMS, copy, copyBytes, flushingSmsLog, () -> {
            try {
                drainSmsRetry();
                manager.insertSmsLogBatch(smsLogTable(), copy);
            } catch (Exception e) {
                if (fallback == null) {
                    log.error("flushSmsLog() failed — buffering {} sms entries ({} bytes) ({})",
                            copy.size(), copyBytes, AccessLogWriter.errorType(e));
                    addToSmsRetry(copy, copyBytes);
                } else {
                    // SMS log is never written to the per-row outage INFO stream.
                    log.error("flushSmsLog() failed — routing {} sms entries ({} bytes) to fallback ({})",
                            copy.size(), copyBytes, AccessLogWriter.errorType(e));
                    List<SmsLogModel> left = fallback.offer(LogType.SMS, copy);
                    if (!left.isEmpty()) addToSmsRetry(left, left == copy ? copyBytes : smsLogBytes(left));
                }
            } finally {
                flushingSmsLog.set(false);
            }
        });
    }

    // ---- flush: order details ----

    public void flushOrderDetail() {
        if (closing.get()) return; // shutdown() flushes everything synchronously
        if (!flushingOrderDetail.compareAndSet(false, true)) return;

        List<OrderDetailModel> copy;
        long copyBytes;
        synchronized (cache) {
            List<OrderDetailModel> list = cache.getOrderDetailBatchList();
            if (list.isEmpty()) {
                flushingOrderDetail.set(false);
                return;
            }
            copy = new ArrayList<>(list);
            copyBytes = cache.orderQueueBytes;
            list.clear();
            cache.orderQueueBytes = 0L;
        }

        submit(LogType.ORDER, copy, copyBytes, flushingOrderDetail, () -> {
            try {
                drainOrderRetry();
                manager.insertOrderDetailBatch(orderDetailTable(), copy);
            } catch (Exception e) {
                if (fallback == null) {
                    log.error("flushOrderDetail() failed — buffering {} order entries ({} bytes) ({})",
                            copy.size(), copyBytes, AccessLogWriter.errorType(e));
                    addToOrderRetry(copy, copyBytes);
                } else {
                    // Order details are never written to the per-row outage INFO stream.
                    log.error("flushOrderDetail() failed — routing {} order entries ({} bytes) to fallback ({})",
                            copy.size(), copyBytes, AccessLogWriter.errorType(e));
                    List<OrderDetailModel> left = fallback.offer(LogType.ORDER, copy);
                    if (!left.isEmpty()) addToOrderRetry(left, left == copy ? copyBytes : orderDetailBytes(left));
                }
            } finally {
                flushingOrderDetail.set(false);
            }
        });
    }

    // ---- scheduled callbacks ----

    private void scheduledFlush() {
        synchronized (cache) {
            if (cache.getBatchList().isEmpty()) return;
        }
        log.info("Scheduler flushing REST access logs...");
        flush();
    }

    private void scheduledFlushAccessLog() {
        synchronized (cache) {
            if (cache.getAccessLogBatchList().isEmpty()) return;
        }
        flushAccessLog();
    }

    private void scheduledFlushLoginReport() {
        synchronized (cache) {
            if (cache.getLoginReportBatchList().isEmpty()) return;
        }
        flushLoginReport();
    }

    private void scheduledFlushEmailLog() {
        synchronized (cache) {
            if (cache.getEmailLogBatchList().isEmpty()) return;
        }
        flushEmailLog();
    }

    private void scheduledFlushSmsLog() {
        synchronized (cache) {
            if (cache.getSmsLogBatchList().isEmpty()) return;
        }
        flushSmsLog();
    }

    private void scheduledFlushOrderDetail() {
        synchronized (cache) {
            if (cache.getOrderDetailBatchList().isEmpty()) return;
        }
        flushOrderDetail();
    }

    // ---- retry buffer helpers ----

    private void drainRestRetry() {
        List<FailedBatch<RestAccessLogModel>> pending;
        synchronized (restRetry) {
            if (restRetry.isEmpty()) return;
            pending = new ArrayList<>(restRetry);
            restRetry.clear();
            restRetryBytes = 0L;
        }
        for (FailedBatch<RestAccessLogModel> batch : pending) {
            try {
                manager.insertRestAccessLogBatch(restTable(), batch.entries);
            } catch (Exception e) {
                log.error("Retry flush failed for {} REST entries ({} bytes) ({})",
                        batch.entries.size(), batch.bytes, AccessLogWriter.errorType(e));
                addToRestRetry(batch.entries, batch.bytes);
            }
        }
    }

    private void drainAccessRetry() {
        List<FailedBatch<AccessLogModel>> pending;
        synchronized (accessRetry) {
            if (accessRetry.isEmpty()) return;
            pending = new ArrayList<>(accessRetry);
            accessRetry.clear();
            accessRetryBytes = 0L;
        }
        for (FailedBatch<AccessLogModel> batch : pending) {
            try {
                manager.insertAccessLogBatch(accessTable(), batch.entries);
            } catch (Exception e) {
                log.error("Retry flush failed for {} access entries ({} bytes) ({})",
                        batch.entries.size(), batch.bytes, AccessLogWriter.errorType(e));
                addToAccessRetry(batch.entries, batch.bytes);
            }
        }
    }

    private void drainLoginReportRetry() {
        List<FailedBatch<UserLoginReportModel>> pending;
        synchronized (loginReportRetry) {
            if (loginReportRetry.isEmpty()) return;
            pending = new ArrayList<>(loginReportRetry);
            loginReportRetry.clear();
            loginReportRetryBytes = 0L;
        }
        for (FailedBatch<UserLoginReportModel> batch : pending) {
            try {
                manager.insertLoginReportBatch(loginReportTable(), batch.entries);
            } catch (Exception e) {
                log.error("Retry flush failed for {} login-report entries ({} bytes) ({})",
                        batch.entries.size(), batch.bytes, AccessLogWriter.errorType(e));
                addToLoginReportRetry(batch.entries, batch.bytes);
            }
        }
    }

    private void drainEmailRetry() {
        List<FailedBatch<EmailLogModel>> pending;
        synchronized (emailRetry) {
            if (emailRetry.isEmpty()) return;
            pending = new ArrayList<>(emailRetry);
            emailRetry.clear();
            emailRetryBytes = 0L;
        }
        for (FailedBatch<EmailLogModel> batch : pending) {
            try {
                manager.insertEmailLogBatch(emailLogTable(), batch.entries);
            } catch (Exception e) {
                log.error("Retry flush failed for {} email entries ({} bytes) ({})",
                        batch.entries.size(), batch.bytes, AccessLogWriter.errorType(e));
                addToEmailRetry(batch.entries, batch.bytes);
            }
        }
    }

    private void drainSmsRetry() {
        List<FailedBatch<SmsLogModel>> pending;
        synchronized (smsRetry) {
            if (smsRetry.isEmpty()) return;
            pending = new ArrayList<>(smsRetry);
            smsRetry.clear();
            smsRetryBytes = 0L;
        }
        for (FailedBatch<SmsLogModel> batch : pending) {
            try {
                manager.insertSmsLogBatch(smsLogTable(), batch.entries);
            } catch (Exception e) {
                log.error("Retry flush failed for {} sms entries ({} bytes) ({})",
                        batch.entries.size(), batch.bytes, AccessLogWriter.errorType(e));
                addToSmsRetry(batch.entries, batch.bytes);
            }
        }
    }

    private void drainOrderRetry() {
        List<FailedBatch<OrderDetailModel>> pending;
        synchronized (orderRetry) {
            if (orderRetry.isEmpty()) return;
            pending = new ArrayList<>(orderRetry);
            orderRetry.clear();
            orderRetryBytes = 0L;
        }
        for (FailedBatch<OrderDetailModel> batch : pending) {
            try {
                manager.insertOrderDetailBatch(orderDetailTable(), batch.entries);
            } catch (Exception e) {
                log.error("Retry flush failed for {} order entries ({} bytes) ({})",
                        batch.entries.size(), batch.bytes, AccessLogWriter.errorType(e));
                addToOrderRetry(batch.entries, batch.bytes);
            }
        }
    }

    private void addToRestRetry(List<RestAccessLogModel> entries, long bytes) {
        synchronized (restRetry) {
            if (retryClosed) { lostAfterShutdown(LogType.REST, entries.size()); return; }
            restRetry.addLast(new FailedBatch<>(entries, bytes));
            restRetryBytes += bytes;
            while (restRetryBytes > retryBufferMaxBytes && !restRetry.isEmpty()) {
                FailedBatch<RestAccessLogModel> oldest = restRetry.pollFirst();
                restRetryBytes -= oldest.bytes;
                log.warn("REST retry buffer over cap ({} bytes) — dropped {} entries ({} bytes)",
                        retryBufferMaxBytes, oldest.entries.size(), oldest.bytes);
            }
        }
    }

    private void addToAccessRetry(List<AccessLogModel> entries, long bytes) {
        synchronized (accessRetry) {
            if (retryClosed) { lostAfterShutdown(LogType.ACCESS, entries.size()); return; }
            accessRetry.addLast(new FailedBatch<>(entries, bytes));
            accessRetryBytes += bytes;
            while (accessRetryBytes > retryBufferMaxBytes && !accessRetry.isEmpty()) {
                FailedBatch<AccessLogModel> oldest = accessRetry.pollFirst();
                accessRetryBytes -= oldest.bytes;
                log.warn("Access retry buffer over cap ({} bytes) — dropped {} entries ({} bytes)",
                        retryBufferMaxBytes, oldest.entries.size(), oldest.bytes);
            }
        }
    }

    private void addToLoginReportRetry(List<UserLoginReportModel> entries, long bytes) {
        synchronized (loginReportRetry) {
            if (retryClosed) { lostAfterShutdown(LogType.LOGIN, entries.size()); return; }
            loginReportRetry.addLast(new FailedBatch<>(entries, bytes));
            loginReportRetryBytes += bytes;
            while (loginReportRetryBytes > retryBufferMaxBytes && !loginReportRetry.isEmpty()) {
                FailedBatch<UserLoginReportModel> oldest = loginReportRetry.pollFirst();
                loginReportRetryBytes -= oldest.bytes;
                log.warn("Login-report retry buffer over cap ({} bytes) — dropped {} entries ({} bytes)",
                        retryBufferMaxBytes, oldest.entries.size(), oldest.bytes);
            }
        }
    }

    private void addToEmailRetry(List<EmailLogModel> entries, long bytes) {
        synchronized (emailRetry) {
            if (retryClosed) { lostAfterShutdown(LogType.EMAIL, entries.size()); return; }
            emailRetry.addLast(new FailedBatch<>(entries, bytes));
            emailRetryBytes += bytes;
            while (emailRetryBytes > retryBufferMaxBytes && !emailRetry.isEmpty()) {
                FailedBatch<EmailLogModel> oldest = emailRetry.pollFirst();
                emailRetryBytes -= oldest.bytes;
                log.warn("Email retry buffer over cap ({} bytes) — dropped {} entries ({} bytes)",
                        retryBufferMaxBytes, oldest.entries.size(), oldest.bytes);
            }
        }
    }

    private void addToSmsRetry(List<SmsLogModel> entries, long bytes) {
        synchronized (smsRetry) {
            if (retryClosed) { lostAfterShutdown(LogType.SMS, entries.size()); return; }
            smsRetry.addLast(new FailedBatch<>(entries, bytes));
            smsRetryBytes += bytes;
            while (smsRetryBytes > retryBufferMaxBytes && !smsRetry.isEmpty()) {
                FailedBatch<SmsLogModel> oldest = smsRetry.pollFirst();
                smsRetryBytes -= oldest.bytes;
                log.warn("SMS retry buffer over cap ({} bytes) — dropped {} entries ({} bytes)",
                        retryBufferMaxBytes, oldest.entries.size(), oldest.bytes);
            }
        }
    }

    private void addToOrderRetry(List<OrderDetailModel> entries, long bytes) {
        synchronized (orderRetry) {
            if (retryClosed) { lostAfterShutdown(LogType.ORDER, entries.size()); return; }
            orderRetry.addLast(new FailedBatch<>(entries, bytes));
            orderRetryBytes += bytes;
            while (orderRetryBytes > retryBufferMaxBytes && !orderRetry.isEmpty()) {
                FailedBatch<OrderDetailModel> oldest = orderRetry.pollFirst();
                orderRetryBytes -= oldest.bytes;
                log.warn("Order retry buffer over cap ({} bytes) — dropped {} entries ({} bytes)",
                        retryBufferMaxBytes, oldest.entries.size(), oldest.bytes);
            }
        }
    }

    // ---- table names ----

    private String restTable()        { return database + ".tbl_rest_access_log"; }
    private String accessTable()      { return database + ".tbl_access_log"; }
    private String loginReportTable() { return database + ".tbl_user_loggedin_report"; }
    private String emailLogTable()    { return database + ".tbl_email_logs"; }
    private String smsLogTable()      { return database + ".tbl_sms_logs"; }
    private String orderDetailTable() { return database + ".tbl_order_details"; }

    // ---- byte estimation ----

    private static long estimateBytes(String req, String res) {
        return (req != null ? req.length() : 0L) + (res != null ? res.length() : 0L);
    }

    private static long restBytes(List<RestAccessLogModel> list) {
        long total = 0L;
        for (RestAccessLogModel m : list) total += estimateBytes(m.getReqBody(), m.getResBody());
        return total;
    }

    private static long accessBytes(List<AccessLogModel> list) {
        long total = 0L;
        for (AccessLogModel m : list) total += estimateBytes(m.getReqBody(), m.getResBody());
        return total;
    }

    private static long loginReportBytes(List<UserLoginReportModel> list) {
        long total = 0L;
        for (UserLoginReportModel m : list) total += estimateLoginReportBytes(m);
        return total;
    }

    private static long estimateLoginReportBytes(UserLoginReportModel model) {
        long bytes = 4L; // visitors (Int32)
        bytes += model.getUserId() != null ? model.getUserId().length() : 0L;
        bytes += model.getSource() != null ? model.getSource().length() : 0L;
        bytes += model.getVendor() != null ? model.getVendor().length() : 0L;
        return bytes;
    }

    private static long emailLogBytes(List<EmailLogModel> list) {
        long total = 0L;
        for (EmailLogModel m : list) total += estimateEmailLogBytes(m);
        return total;
    }

    private static long estimateEmailLogBytes(EmailLogModel m) {
        return len(m.getUserId()) + len(m.getEmail()) + len(m.getOtp()) + len(m.getEmailHost())
                + len(m.getEmailPort()) + len(m.getEmailFrom()) + len(m.getEmailSubject())
                + len(m.getEmailContent()) + len(m.getEmailResponse()) + len(m.getEmailStatus())
                + len(m.getCreatedBy()) + len(m.getSource()) + len(m.getFiller());
    }

    private static long smsLogBytes(List<SmsLogModel> list) {
        long total = 0L;
        for (SmsLogModel m : list) total += estimateSmsLogBytes(m);
        return total;
    }

    private static long estimateSmsLogBytes(SmsLogModel m) {
        return len(m.getUserId()) + len(m.getMobile()) + len(m.getOtp()) + len(m.getUrl())
                + len(m.getRequestMessage()) + len(m.getResponseMessage()) + len(m.getSentStatus())
                + len(m.getCreatedBy()) + len(m.getSource()) + len(m.getFiller());
    }

    private static long orderDetailBytes(List<OrderDetailModel> list) {
        long total = 0L;
        for (OrderDetailModel m : list) total += estimateOrderDetailBytes(m);
        return total;
    }

    private static long estimateOrderDetailBytes(OrderDetailModel m) {
        return len(m.getUserId()) + len(m.getAccId()) + len(m.getUser()) + len(m.getToken())
                + len(m.getExchange()) + len(m.getTradingSymbol()) + len(m.getAction())
                + len(m.getTransType()) + len(m.getProduct()) + len(m.getValidity()) + len(m.getPrcType())
                + len(m.getOrderType()) + len(m.getCustomerFirm()) + len(m.getQty()) + len(m.getPrice())
                + len(m.getTriggerPrice()) + len(m.getDiscQty()) + len(m.getCancelledSize())
                + len(m.getMktProtectionPrice()) + len(m.getOrderNo()) + len(m.getTarget())
                + len(m.getStopLossValue()) + len(m.getTrailingStopLoss()) + len(m.getTickSize())
                + len(m.getLtpOrAtp()) + len(m.getSqrOffAbsOrTick()) + len(m.getSlabsOrTick())
                + len(m.getTrailTickYesNo()) + len(m.getClassification()) + len(m.getVendorCode())
                + len(m.getFlagToAddCategory()) + len(m.getOrderCriteria()) + len(m.getPosSqrOffFlag())
                + len(m.getAlgoId()) + len(m.getOrderTag()) + len(m.getComments()) + len(m.getSource())
                + len(m.getMethod()) + len(m.getModule()) + len(m.getDeviceIp()) + len(m.getDeviceId())
                + len(m.getStatus()) + len(m.getRejReason()) + len(m.getCreatedBy())
                + len(m.getActiveStatus()) + len(m.getAppCode()) + len(m.getSourcePlatform())
                + len(m.getFiller1()) + len(m.getFiller2()) + len(m.getFiller3()) + len(m.getFiller4());
    }

    private static long len(String s) {
        return s != null ? s.length() : 0L;
    }

    // ---- lifecycle ----

    void scheduleDaily(Runnable task) {
        if (closing.get()) return;
        try {
            scheduler.scheduleAtFixedRate(task, 24, 24, TimeUnit.HOURS);
        } catch (RejectedExecutionException e) {
            log.debug("Daily task not scheduled — logger is shutting down");
        }
    }

    /**
     * Graceful shutdown: flushes every queued and retry-pending row of all six log types and
     * returns only when that is done (or the time budget is used up). Safe to call more than once —
     * later calls do nothing. Never throws.
     *
     * <ol>
     *   <li>Stops the scheduler and waits for a running tick.</li>
     *   <li>Waits for in-flight background flushes (their failures land in retry/fallback).</li>
     *   <li>On this thread, inserts the retry buffers, never-started flush tasks and queues,
     *       ignoring the per-type "flushing" flags.</li>
     *   <li>Rows ClickHouse does not take go to the fallback store; rows that cannot be saved at
     *       all are reported at ERROR with their count.</li>
     *   <li>Stops the fallback recovery thread.</li>
     * </ol>
     * All waiting on ClickHouse shares one budget of {@code shutdownTimeoutSeconds}; once it is used
     * up no new insert is started and remaining rows go straight to fallback (or are reported lost).
     */
    public void shutdown() {
        if (!closing.compareAndSet(false, true)) {
            log.debug("shutdown() already called; ignoring");
            return;
        }
        try {
            doShutdown();
        } catch (Throwable t) {
            log.error("ClickHouse logger shutdown failed ({}); some rows may not have been saved",
                    AccessLogWriter.errorType(t));
            log.debug("Shutdown failure detail", t);
            pool.shutdownNow();
            scheduler.shutdownNow();
        } finally {
            queuesClosed = true;
            retryClosed  = true;
            if (shutdownInterrupted) Thread.currentThread().interrupt(); // restore for the caller
        }
    }

    private void doShutdown() {
        finalDeadlineNanos = System.nanoTime() + TimeUnit.SECONDS.toNanos(shutdownTimeoutSeconds);
        log.info("ClickHouse logger shutting down — flushing pending logs (timeout {} s)", shutdownTimeoutSeconds);

        if (fallback != null) fallback.stopRecovery(); // no new replay cycles; awaited at the end

        // 1. Scheduler: no new ticks; let a running one finish (it can only hand work to the pool).
        scheduler.shutdown();
        if (!awaitUntil(scheduler, finalDeadlineNanos)) {
            scheduler.shutdownNow();
            log.warn("Flush scheduler did not stop within the shutdown timeout; interrupted it");
        }

        // 2. In-flight background flushes. Their failures go to fallback / the retry buffers,
        //    which step 3 drains.
        pool.shutdown();
        Map<LogType, List<FailedBatch<Object>>> work = new EnumMap<>(LogType.class);
        for (LogType t : LogType.values()) work.put(t, new ArrayList<>());

        if (!awaitUntil(pool, finalDeadlineNanos)) {
            int rows = 0;
            for (Runnable r : pool.shutdownNow()) {
                if (r instanceof FlushTask) {
                    FlushTask t = (FlushTask) r;
                    work.get(t.type).add(new FailedBatch<>(t.rows, t.bytes)); // still in memory — not lost
                    rows += t.rows.size();
                }
            }
            if (rows > 0) {
                log.error("ClickHouse shutdown timeout ({} s) reached with {} rows still waiting for a flush "
                        + "worker; {}", shutdownTimeoutSeconds, rows,
                        fallback != null ? "saving them to the fallback store instead"
                                         : "they cannot be saved (fallback is disabled)");
            }
            awaitUntil(pool, System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(INTERRUPT_GRACE_MS));
            int activeRows = 0;
            int active = 0;
            for (FlushTask t : activeTasks) { active++; activeRows += t.rows.size(); }
            if (active > 0) {
                log.error("ClickHouse shutdown timeout ({} s) reached: {} in-flight insert(s) with {} rows were "
                        + "still running and were interrupted; those rows may be lost",
                        shutdownTimeoutSeconds, active, activeRows);
            }
        }

        // 3. Take everything still buffered: retry buffers, then queues (after any never-started tasks above).
        retryClosed = true;
        synchronized (restRetry)        { moveAll(restRetry, work.get(LogType.REST));          restRetryBytes = 0L; }
        synchronized (accessRetry)      { moveAll(accessRetry, work.get(LogType.ACCESS));      accessRetryBytes = 0L; }
        synchronized (loginReportRetry) { moveAll(loginReportRetry, work.get(LogType.LOGIN));  loginReportRetryBytes = 0L; }
        synchronized (emailRetry)       { moveAll(emailRetry, work.get(LogType.EMAIL));        emailRetryBytes = 0L; }
        synchronized (smsRetry)         { moveAll(smsRetry, work.get(LogType.SMS));            smsRetryBytes = 0L; }
        synchronized (orderRetry)       { moveAll(orderRetry, work.get(LogType.ORDER));        orderRetryBytes = 0L; }
        synchronized (cache) {
            queuesClosed = true;
            moveQueue(cache.getBatchList(),            cache.restQueueBytes,        work.get(LogType.REST));
            moveQueue(cache.getAccessLogBatchList(),   cache.accessQueueBytes,      work.get(LogType.ACCESS));
            moveQueue(cache.getLoginReportBatchList(), cache.loginReportQueueBytes, work.get(LogType.LOGIN));
            moveQueue(cache.getEmailLogBatchList(),    cache.emailQueueBytes,       work.get(LogType.EMAIL));
            moveQueue(cache.getSmsLogBatchList(),      cache.smsQueueBytes,         work.get(LogType.SMS));
            moveQueue(cache.getOrderDetailBatchList(), cache.orderQueueBytes,       work.get(LogType.ORDER));
            cache.restQueueBytes = cache.accessQueueBytes = cache.loginReportQueueBytes = 0L;
            cache.emailQueueBytes = cache.smsQueueBytes = cache.orderQueueBytes = 0L;
        }

        // 4. Synchronous final flush on this thread.
        long[] totals = new long[3]; // inserted, saved to fallback, lost
        finalFlush(LogType.REST,   work.get(LogType.REST),   rows -> manager.insertRestAccessLogBatch(restTable(), cast(rows)), totals);
        finalFlush(LogType.ACCESS, work.get(LogType.ACCESS), rows -> manager.insertAccessLogBatch(accessTable(), cast(rows)), totals);
        finalFlush(LogType.LOGIN,  work.get(LogType.LOGIN),  rows -> manager.insertLoginReportBatch(loginReportTable(), cast(rows)), totals);
        finalFlush(LogType.EMAIL,  work.get(LogType.EMAIL),  rows -> manager.insertEmailLogBatch(emailLogTable(), cast(rows)), totals);
        finalFlush(LogType.SMS,    work.get(LogType.SMS),    rows -> manager.insertSmsLogBatch(smsLogTable(), cast(rows)), totals);
        finalFlush(LogType.ORDER,  work.get(LogType.ORDER),  rows -> manager.insertOrderDetailBatch(orderDetailTable(), cast(rows)), totals);

        // 5. Fallback recovery thread.
        if (fallback != null) fallback.shutdown();

        if (totals[2] > 0) {
            log.error("ClickHouse logger shut down: {} rows could NOT be saved and are lost "
                    + "({} inserted, {} saved to fallback){}", totals[2], totals[0], totals[1],
                    fallback == null ? " — fallback is disabled" : "");
        } else {
            log.info("ClickHouse logger shut down cleanly: {} pending rows flushed ({} inserted, {} saved to fallback)",
                    totals[0] + totals[1], totals[0], totals[1]);
        }
    }

    @FunctionalInterface
    private interface BatchInsert {
        void insert(List<Object> rows) throws Exception;
    }

    /** Inserts each batch; what ClickHouse does not take goes to fallback; the rest is counted as lost. */
    private void finalFlush(LogType type, List<FailedBatch<Object>> batches, BatchInsert insert, long[] totals) {
        long total = 0, inserted = 0, saved = 0, lost = 0;
        for (FailedBatch<Object> b : batches) {
            List<Object> rows = b.entries;
            if (rows == null || rows.isEmpty()) continue;
            total += rows.size();
            if (shouldTryClickHouse()) {
                try {
                    insert.insert(rows);
                    inserted += rows.size();
                    continue;
                } catch (Throwable e) {
                    finalClickHouseFailed = true;
                    log.error("Final {} insert of {} rows failed during shutdown ({})",
                            type.dir(), rows.size(), AccessLogWriter.errorType(e));
                    log.debug("Final insert failure detail", e);
                }
            }
            int left = saveToFallback(type, rows);
            saved += rows.size() - left;
            lost  += left;
        }
        if (total == 0) return;
        totals[0] += inserted;
        totals[1] += saved;
        totals[2] += lost;
        if (lost > 0) {
            log.error("ClickHouse shutdown: {} {} rows could NOT be saved and are lost ({} inserted, {} saved to fallback){}",
                    lost, type.dir(), inserted, saved, fallback == null ? " — fallback is disabled" : "");
        } else {
            log.info("ClickHouse shutdown: flushed {} {} rows ({} inserted, {} saved to fallback)",
                    total, type.dir(), inserted, saved);
        }
    }

    /**
     * After the time budget is used up no new insert is started. With fallback enabled, one failed
     * final insert also sends the rest straight to fallback (ClickHouse is likely down, and each
     * further attempt would wait on a connection timeout).
     */
    private boolean shouldTryClickHouse() {
        if (System.nanoTime() - finalDeadlineNanos >= 0) return false;
        return fallback == null || !finalClickHouseFailed;
    }

    /** Returns how many rows could NOT be stored. Never throws. */
    private int saveToFallback(LogType type, List<Object> rows) {
        if (fallback == null) return rows.size();
        try {
            if (type == LogType.ACCESS || type == LogType.REST) fallback.logOutageRows(type, rows);
            List<Object> left = fallback.offer(type, rows);
            return left == null ? 0 : left.size();
        } catch (Throwable t) {
            log.error("Fallback write failed during shutdown for {} {} rows ({})",
                    rows.size(), type.dir(), AccessLogWriter.errorType(t));
            return rows.size();
        }
    }

    /** Waits for termination until the deadline. Interrupts are remembered and re-set at the end of shutdown(). */
    private boolean awaitUntil(ExecutorService es, long deadlineNanos) {
        while (!es.isTerminated()) {
            long remaining = deadlineNanos - System.nanoTime();
            if (remaining <= 0) return false;
            try {
                es.awaitTermination(remaining, TimeUnit.NANOSECONDS);
            } catch (InterruptedException e) {
                shutdownInterrupted = true; // keep waiting: the wait is bounded by the deadline anyway
            }
        }
        return true;
    }

    @SuppressWarnings({ "unchecked", "rawtypes" })
    private static void moveAll(Deque retry, List<FailedBatch<Object>> out) {
        out.addAll(retry);
        retry.clear();
    }

    @SuppressWarnings("unchecked")
    private static void moveQueue(List<?> queue, long bytes, List<FailedBatch<Object>> out) {
        if (queue.isEmpty()) return;
        out.add(new FailedBatch<>(new ArrayList<Object>(queue), bytes));
        queue.clear();
    }

    @SuppressWarnings("unchecked")
    private static <T> List<T> cast(List<Object> rows) {
        return (List<T>) (List<?>) rows;
    }

    /** Hands a flush to the pool; if the pool is already shut down, puts the rows back in the queue. */
    @SuppressWarnings("unchecked")
    private void submit(LogType type, List<?> copy, long bytes, AtomicBoolean flag, Runnable body) {
        try {
            pool.execute(new FlushTask(type, (List<Object>) copy, bytes, body));
        } catch (RejectedExecutionException e) {
            requeue(type, copy, bytes);
            flag.set(false);
        }
    }

    @SuppressWarnings({ "unchecked", "rawtypes" })
    private void requeue(LogType type, List<?> rows, long bytes) {
        synchronized (cache) {
            if (queuesClosed) {
                lostAfterShutdown(type, rows.size());
                return;
            }
            List target;
            switch (type) {
                case REST:   target = cache.getBatchList();            cache.restQueueBytes        += bytes; break;
                case ACCESS: target = cache.getAccessLogBatchList();   cache.accessQueueBytes      += bytes; break;
                case LOGIN:  target = cache.getLoginReportBatchList(); cache.loginReportQueueBytes += bytes; break;
                case EMAIL:  target = cache.getEmailLogBatchList();    cache.emailQueueBytes       += bytes; break;
                case SMS:    target = cache.getSmsLogBatchList();      cache.smsQueueBytes         += bytes; break;
                default:     target = cache.getOrderDetailBatchList(); cache.orderQueueBytes       += bytes; break;
            }
            target.addAll(0, rows);
        }
    }

    private void lostAfterShutdown(LogType type, int rows) {
        log.error("ClickHouse logger is shut down: {} {} rows could NOT be saved and are lost", rows, type.dir());
    }

    /** add*() after the final flush: the row cannot be saved. Logged once, then at DEBUG. */
    private void rejectAfterShutdown() {
        if (warnedAddAfterClose.compareAndSet(false, true)) {
            log.warn("ClickHouse logger is shut down; log entries added after shutdown() are dropped "
                    + "(further drops are logged at DEBUG)");
        } else {
            log.debug("ClickHouse logger is shut down; log entry dropped");
        }
    }

    // ---- inner types ----

    /** A pool task that remembers its rows, so a timed-out shutdown can still save or count them. */
    private final class FlushTask implements Runnable {
        final LogType      type;
        final List<Object> rows;
        final long         bytes;
        final Runnable     body;

        FlushTask(LogType type, List<Object> rows, long bytes, Runnable body) {
            this.type  = type;
            this.rows  = rows;
            this.bytes = bytes;
            this.body  = body;
        }

        @Override
        public void run() {
            activeTasks.add(this);
            try {
                body.run();
            } finally {
                activeTasks.remove(this);
            }
        }
    }

    private static class FailedBatch<T> {
        final List<T> entries;
        final long    bytes;

        FailedBatch(List<T> entries, long bytes) {
            this.entries = entries;
            this.bytes   = bytes;
        }
    }
}
