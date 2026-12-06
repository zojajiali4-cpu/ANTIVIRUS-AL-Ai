package com.antivirusalai.intel

import android.content.Context
import androidx.work.BackoffPolicy
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import java.util.concurrent.TimeUnit

/**
 * Background refresh of signed intelligence only.
 * It is not a real-time file, process, or network monitor.
 */
class ThreatFeedRefreshWorker(
    appContext: Context,
    parameters: WorkerParameters
) : CoroutineWorker(appContext, parameters) {
    override suspend fun doWork(): Result =
        try {
            var feedRefreshError: String? = null
            var contentRulesRefreshError: String? = null

            try {
                ThreatFeedRuntime.refresh(applicationContext)
            } catch (cancelled: kotlinx.coroutines.CancellationException) {
                throw cancelled
            } catch (error: Exception) {
                feedRefreshError = error.message ?: error.javaClass.simpleName
            }

            // Refresh independently: one channel's failure must not stop the other.
            try {
                ContentRuleBundleRuntime.refresh(applicationContext)
            } catch (cancelled: kotlinx.coroutines.CancellationException) {
                throw cancelled
            } catch (error: Exception) {
                contentRulesRefreshError = error.message ?: error.javaClass.simpleName
            }

            // Determine readiness from the accepted on-device snapshots, not only
            // from whether this particular download attempt returned successfully.
            val currentFeed = runCatching {
                ThreatFeedRuntime.currentFeed(applicationContext)
            }.getOrNull()
            val feedStatus = runCatching {
                ThreatFeedRuntime.status(applicationContext)
            }.getOrElse {
                ThreatFeedStatus(ThreatFeedFreshness.UNAVAILABLE, "STATUS_READ_FAILED")
            }
            val currentRules = runCatching {
                ContentRuleBundleRuntime.current(applicationContext)
            }.getOrNull()
            val rulesState = runCatching {
                ContentRuleBundleRuntime.state(applicationContext)
            }.getOrDefault(ContentRuleBundleState.INVALID)

            val now = System.currentTimeMillis() / 1000L
            val activeHashCount = currentFeed?.indicators?.values
                ?.count { it.expiresAtEpochSeconds > now } ?: 0
            val preferences = applicationContext.getSharedPreferences(
                "threat-feed-status",
                Context.MODE_PRIVATE
            )
            val editor = preferences.edit()
                .putString("feed_state", feedStatus.freshness.name)
                .putString("feed_error", feedRefreshError)
                .putLong("active_hash_count", activeHashCount.toLong())
                .putBoolean("feed_truncated", currentFeed?.truncated ?: false)
                .putString("content_rules_state", rulesState.name)
                .putString("content_rules_error", contentRulesRefreshError)
                .putLong("content_rules_version", currentRules?.version ?: 0L)
                .putInt("content_rules_count", currentRules?.rules?.size ?: 0)
                .putLong("last_attempted_at", System.currentTimeMillis())

            currentFeed?.let {
                editor.putLong("version", it.version)
                    .putInt("indicator_count", it.indicators.size)
                    .putLong("expires_at", it.expiresAtEpochSeconds)
                    .putLong("updated_at", it.issuedAtEpochSeconds * 1000L)
                    .putString(
                        "source_counts",
                        it.sourceCounts.toSortedMap().entries.joinToString(",") { entry ->
                            entry.key + ":" + entry.value
                        }
                    )
            }
            editor.apply()

            val feedReady = currentFeed != null &&
                feedStatus.freshness == ThreatFeedFreshness.UP_TO_DATE
            val contentRulesReady = currentRules != null &&
                rulesState == ContentRuleBundleState.CURRENT

            // The SHA-256 feed is the live file-reputation channel used directly by
            // scans. Missing reviewed content rules must be reported separately,
            // but must not keep the successful hash-feed refresh in an endless retry
            // state. The periodic worker will retry the independent rules channel.
            if (feedReady) Result.success() else Result.retry()
        } catch (cancelled: kotlinx.coroutines.CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            Result.retry()
        }
}

object ThreatFeedScheduler {
    const val PERIODIC_WORK_NAME = "alai-signed-feed-periodic-refresh"
    const val FIRST_RUN_WORK_NAME = "alai-signed-feed-first-refresh"

    fun schedule(context: Context) {
        val constraints = Constraints.Builder()
            .setRequiredNetworkType(NetworkType.CONNECTED)
            .setRequiresBatteryNotLow(true)
            .build()

        val periodic = PeriodicWorkRequestBuilder<ThreatFeedRefreshWorker>(
            6, TimeUnit.HOURS
        )
            .setConstraints(constraints)
            .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 30, TimeUnit.MINUTES)
            .build()

        // First refresh should not wait for the battery-not-low condition.
        // A network connection is sufficient; WorkManager still applies its own
        // execution and quota policies.
        val firstRunConstraints = Constraints.Builder()
            .setRequiredNetworkType(NetworkType.CONNECTED)
            .build()

        val firstRun = OneTimeWorkRequestBuilder<ThreatFeedRefreshWorker>()
            .setConstraints(firstRunConstraints)
            .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 15, TimeUnit.MINUTES)
            .build()

        WorkManager.getInstance(context.applicationContext).enqueueUniquePeriodicWork(
            PERIODIC_WORK_NAME,
            ExistingPeriodicWorkPolicy.UPDATE,
            periodic
        )
        WorkManager.getInstance(context.applicationContext).enqueueUniqueWork(
            FIRST_RUN_WORK_NAME,
            ExistingWorkPolicy.KEEP,
            firstRun
        )
    }
}
