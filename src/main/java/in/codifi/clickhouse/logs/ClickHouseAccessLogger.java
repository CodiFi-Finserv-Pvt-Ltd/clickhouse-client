package in.codifi.clickhouse.logs;

import javax.sql.DataSource;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import in.codifi.clickhouse.logs.fallback.FallbackConfig;
import in.codifi.clickhouse.logs.fallback.FallbackManager;
import in.codifi.clickhouse.logs.masking.MaskingConfig;
import in.codifi.clickhouse.logs.model.AccessLogModel;
import in.codifi.clickhouse.logs.model.EmailLogModel;
import in.codifi.clickhouse.logs.model.OrderDetailModel;
import in.codifi.clickhouse.logs.model.RestAccessLogModel;
import in.codifi.clickhouse.logs.model.SmsLogModel;
import in.codifi.clickhouse.logs.model.UserLoginReportModel;

/**
 * Public entry point for the codifi-clickhouse-logs-core library.
 *
 * <p>Usage:
 * <pre>
 *   ClickHouseAccessLogger logger = new ClickHouseAccessLogger(dataSource, 2000);
 *   logger.add(restLog);
 *   logger.addAccessLog(accessLog);
 *   // on application shutdown:
 *   logger.shutdown();
 * </pre>
 */
public class ClickHouseAccessLogger {

    private static final Logger log = LoggerFactory.getLogger(ClickHouseAccessLogger.class);

    private final AccessLogBatchService batchService;
    private final MaskingConfig maskingConfigRef; // closed on shutdown (stops the secret-retry thread)
    private volatile Thread             initThread; // table-init retry loop; stopped on shutdown

    // Default values used when shorter constructors delegate.
    private static final int    DEFAULT_BATCH_SIZE             = 2000;
    private static final int    DEFAULT_FLUSH_INTERVAL_SECONDS = 60;
    private static final boolean DEFAULT_CREATE_TABLES         = true;
    private static final String DEFAULT_DATABASE               = "logs_db";
    private static final boolean DEFAULT_MASKING_ENABLED       = false;
    private static final long   DEFAULT_MAX_BATCH_BYTES        = 10_000_000L;
    private static final long   DEFAULT_RETRY_BUFFER_MAX_BYTES = 50_000_000L;
    private static final int    DEFAULT_TABLE_RETRY_SECONDS    = 300;
    private static final int    DEFAULT_SHUTDOWN_TIMEOUT_SECONDS = AccessLogBatchService.DEFAULT_SHUTDOWN_TIMEOUT_SECONDS;

    // ---- existing constructors — all delegate, kept for source/binary compat ----

    public ClickHouseAccessLogger(DataSource ds, int batchSize) {
        this(ds, batchSize, DEFAULT_FLUSH_INTERVAL_SECONDS, DEFAULT_CREATE_TABLES, DEFAULT_DATABASE,
                DEFAULT_MASKING_ENABLED, DEFAULT_MAX_BATCH_BYTES, DEFAULT_RETRY_BUFFER_MAX_BYTES,
                DEFAULT_TABLE_RETRY_SECONDS);
    }

    public ClickHouseAccessLogger(DataSource ds, int batchSize, boolean createTables, String database) {
        this(ds, batchSize, DEFAULT_FLUSH_INTERVAL_SECONDS, createTables, database,
                DEFAULT_MASKING_ENABLED, DEFAULT_MAX_BATCH_BYTES, DEFAULT_RETRY_BUFFER_MAX_BYTES,
                DEFAULT_TABLE_RETRY_SECONDS);
    }

    public ClickHouseAccessLogger(DataSource ds, int batchSize, int flushIntervalSeconds,
            boolean createTables, String database) {
        this(ds, batchSize, flushIntervalSeconds, createTables, database,
                DEFAULT_MASKING_ENABLED, DEFAULT_MAX_BATCH_BYTES, DEFAULT_RETRY_BUFFER_MAX_BYTES,
                DEFAULT_TABLE_RETRY_SECONDS);
    }

    public ClickHouseAccessLogger(DataSource ds, int batchSize, int flushIntervalSeconds,
            boolean createTables, String database, boolean maskingEnabled) {
        this(ds, batchSize, flushIntervalSeconds, createTables, database, maskingEnabled,
                DEFAULT_MAX_BATCH_BYTES, DEFAULT_RETRY_BUFFER_MAX_BYTES, DEFAULT_TABLE_RETRY_SECONDS);
    }

    // ---- 2.0.0 full constructor ----

    /**
     * @param ds                    DataSource pointing at ClickHouse.
     * @param batchSize             Entries to accumulate before a count-based flush.
     * @param flushIntervalSeconds  Periodic flush interval; values below 1 default to 60.
     * @param createTables          When true, creates/verifies the two fixed tables on startup.
     * @param database              ClickHouse database name (e.g. "logs_db").
     * @param maskingEnabled        When true, req/res bodies are masked before insert.
     * @param maxBatchBytes         Byte threshold that triggers an immediate flush (default 10 MB).
     * @param retryBufferMaxBytes   Max bytes kept in the in-memory retry buffer (default 50 MB).
     *                              Oldest batches are evicted when the cap is exceeded.
     * @param tableRetrySeconds     Seconds between table-creation retries if ClickHouse is down (default 300).
     */
    public ClickHouseAccessLogger(DataSource ds, int batchSize, int flushIntervalSeconds,
            boolean createTables, String database, boolean maskingEnabled,
            long maxBatchBytes, long retryBufferMaxBytes, int tableRetrySeconds) {
        this(ds, batchSize, flushIntervalSeconds, createTables, database, maskingEnabled,
                maxBatchBytes, retryBufferMaxBytes, tableRetrySeconds, FallbackConfig.defaults());
    }

    // ---- 2.2.0 constructor with disk/S3 fallback ----

    /**
     * Same as the 2.0.0 constructor, plus a fallback store for failed batches.
     *
     * @param fallbackConfig  Disk/S3 fallback settings (see {@link FallbackConfig#fromProperties}).
     *                        {@code null}, disabled, or invalid config logs a WARN where relevant and
     *                        keeps the in-memory retry buffer — it never fails construction.
     */
    public ClickHouseAccessLogger(DataSource ds, int batchSize, int flushIntervalSeconds,
            boolean createTables, String database, boolean maskingEnabled,
            long maxBatchBytes, long retryBufferMaxBytes, int tableRetrySeconds,
            FallbackConfig fallbackConfig) {
        this(ds, batchSize, flushIntervalSeconds, createTables, database, maskingEnabled,
                maxBatchBytes, retryBufferMaxBytes, tableRetrySeconds, fallbackConfig, null);
    }

    // ---- 2.3.1 constructor with configurable masking ----

    /**
     * Same as the 2.2.0 constructor, plus per-project masking rules.
     *
     * @param maskingConfig  Masking rules (see {@link MaskingConfig#fromProperties}). When non-null,
     *                       its enabled flag and rules govern req/res body masking and
     *                       {@code maskingEnabled} is ignored. {@code null} keeps the legacy
     *                       behaviour driven by {@code maskingEnabled}.
     */
    public ClickHouseAccessLogger(DataSource ds, int batchSize, int flushIntervalSeconds,
            boolean createTables, String database, boolean maskingEnabled,
            long maxBatchBytes, long retryBufferMaxBytes, int tableRetrySeconds,
            FallbackConfig fallbackConfig, MaskingConfig maskingConfig) {
        this(ds, batchSize, flushIntervalSeconds, createTables, database, maskingEnabled,
                maxBatchBytes, retryBufferMaxBytes, tableRetrySeconds, fallbackConfig, maskingConfig,
                DEFAULT_SHUTDOWN_TIMEOUT_SECONDS);
    }

    // ---- 2.3.1 constructor with configurable shutdown timeout ----

    /**
     * Same as the constructor above, plus the shutdown time budget.
     *
     * @param shutdownTimeoutSeconds  Total time {@link #shutdown()} may spend waiting on ClickHouse
     *                                (default 30). When it is used up, remaining rows go to the
     *                                fallback store, or are reported at ERROR if fallback is disabled.
     *                                Keep it below your platform's stop timeout (systemd
     *                                {@code TimeoutStopSec}, Kubernetes {@code terminationGracePeriodSeconds}).
     */
    public ClickHouseAccessLogger(DataSource ds, int batchSize, int flushIntervalSeconds,
            boolean createTables, String database, boolean maskingEnabled,
            long maxBatchBytes, long retryBufferMaxBytes, int tableRetrySeconds,
            FallbackConfig fallbackConfig, MaskingConfig maskingConfig, int shutdownTimeoutSeconds) {
        this(ds, batchSize, flushIntervalSeconds, createTables, database, maskingEnabled,
                maxBatchBytes, retryBufferMaxBytes, tableRetrySeconds, fallbackConfig, maskingConfig,
                shutdownTimeoutSeconds, 0L);
    }

    // ---- 2.3.1 constructor with queue cap ----

    /**
     * Same as the constructor above, plus a cap on the in-memory queue of each log type.
     *
     * @param maxQueueRows  When &gt; 0, a queue that reaches this many rows is moved to the fallback
     *                      store instead of growing further (nothing is dropped). Turning this on
     *                      forces fallback ON for all log types, whatever {@code fallbackConfig} says.
     *                      {@code 0} (default) = no cap.
     */
    public ClickHouseAccessLogger(DataSource ds, int batchSize, int flushIntervalSeconds,
            boolean createTables, String database, boolean maskingEnabled,
            long maxBatchBytes, long retryBufferMaxBytes, int tableRetrySeconds,
            FallbackConfig fallbackConfig, MaskingConfig maskingConfig, int shutdownTimeoutSeconds,
            long maxQueueRows) {

        if (maxQueueRows > 0) {
            fallbackConfig = (fallbackConfig != null ? fallbackConfig : FallbackConfig.defaults())
                    .forceEnabledForQueueCap();
        }

        if (maskingConfig != null) {
            log.info("ClickHouse body masking: {}", maskingConfig);
            maskingConfig.init(); // fetch the hash secret during initial load (never throws)
        }

        int interval = flushIntervalSeconds < 1 ? 60 : flushIntervalSeconds;
        if (interval != flushIntervalSeconds) {
            log.warn("flushIntervalSeconds ({}) is invalid; defaulting to 60", flushIntervalSeconds);
        }

        this.maskingConfigRef = maskingConfig;
        AccessLogWriter writer = new AccessLogWriter(ds, maskingEnabled, maskingConfig);
        AccessLogCache  cache  = new AccessLogCache();
        FallbackManager fallback = FallbackManager.create(fallbackConfig, ds, database, maskingEnabled, maskingConfig);
        this.batchService      = new AccessLogBatchService(cache, writer, batchSize, interval,
                database, maxBatchBytes, retryBufferMaxBytes, fallback, shutdownTimeoutSeconds, maxQueueRows);

        if (createTables) {
            AccessLogTableManager tableManager = new AccessLogTableManager(ds, database);
            Thread initThread = new Thread(() -> {
                while (!Thread.currentThread().isInterrupted()) {
                    try {
                        if (tableManager.ensureTables()) {
                            batchService.scheduleDaily(() -> tableManager.ensureTables());
                            log.info("ClickHouse tables ready in database '{}'", database);
                            return;
                        }
                    } catch (Exception e) {
                        log.error("ensureTables() threw unexpectedly: {}", e.getMessage(), e);
                    }
                    log.warn("Tables not ready; retrying in {} s", tableRetrySeconds);
                    try {
                        Thread.sleep(tableRetrySeconds * 1000L);
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        return;
                    }
                }
            });
            initThread.setDaemon(true);
            initThread.setName("ch-table-init");
            this.initThread = initThread;
            initThread.start();
        }
    }

    // ---- public API ----

    /** Enqueues a REST API access log entry. */
    public void add(RestAccessLogModel model) {
        batchService.add(model);
    }

    /** Enqueues a general access log entry. */
    public void addAccessLog(AccessLogModel model) {
        batchService.addAccessLog(model);
    }

    /** Enqueues a user login-report entry. */
    public void addLoginReport(UserLoginReportModel model) {
        batchService.addLoginReport(model);
    }

    /** Enqueues an email log entry (tbl_email_logs). */
    public void addEmailLog(EmailLogModel model) {
        batchService.addEmailLog(model);
    }

    /** Enqueues an SMS log entry (tbl_sms_logs). */
    public void addSmsLog(SmsLogModel model) {
        batchService.addSmsLog(model);
    }

    /** Enqueues an order-details entry (tbl_order_details). */
    public void addOrderDetail(OrderDetailModel model) {
        batchService.addOrderDetail(model);
    }

    /**
     * Graceful shutdown — call from {@code @PreDestroy} / a shutdown hook. Synchronously flushes every
     * queued and retry-pending row of all log types and returns when done (bounded by
     * {@code shutdownTimeoutSeconds}). Rows ClickHouse does not take go to the fallback store; rows
     * that cannot be saved at all are logged at ERROR with their count. Safe to call more than once;
     * later calls do nothing. Never throws.
     */
    public void shutdown() {
        try {
            Thread t = initThread;
            if (t != null) t.interrupt(); // stop the table-init retry loop
        } catch (Throwable ignore) {
            // never throw to the caller
        }
        try {
            batchService.shutdown();
            if (maskingConfigRef != null) maskingConfigRef.close();
        } catch (Throwable t) {
            log.error("ClickHouse logger shutdown failed ({})", AccessLogWriter.errorType(t));
            log.debug("Shutdown failure detail", t);
        }
    }
}
