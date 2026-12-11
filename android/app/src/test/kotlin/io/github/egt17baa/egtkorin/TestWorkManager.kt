// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin

import android.content.Context
import androidx.work.Configuration
import androidx.work.DelegatingWorkerFactory
import androidx.work.WorkManager
import androidx.work.WorkerFactory
import java.util.concurrent.Executors

/**
 * The one WorkManager of the Robolectric tests. Its instance is static, so it is initialised once per test JVM (by
 * whichever test class comes first); each test class adds its own worker factory (by class, once), and a factory that
 * does not know a worker leaves it to the next. Without this, the first class's factory would build every later
 * class's workers.
 */
object TestWorkManager {
    private val factory = DelegatingWorkerFactory()
    private val added = mutableSetOf<Class<*>>()

    @Synchronized
    fun ensure(
        context: Context,
        workers: WorkerFactory,
    ) {
        if (added.add(workers::class.java)) factory.addFactory(workers)
        if (WorkManager.isInitialized()) return
        // Worker threads, not the test (main) thread: Room refuses the main thread, and startWork runs there.
        val threads = Executors.newFixedThreadPool(2)
        val configuration =
            Configuration
                .Builder()
                .setExecutor(threads)
                .setTaskExecutor(threads)
                .setWorkerFactory(factory)
                .build()
        WorkManager.initialize(context, configuration)
    }
}
