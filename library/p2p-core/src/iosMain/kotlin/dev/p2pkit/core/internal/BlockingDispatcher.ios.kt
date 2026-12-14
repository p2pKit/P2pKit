package dev.p2pkit.core.internal

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO

// Share the elastic kotlinx.coroutines Dispatchers.IO pool instead of eagerly
// spawning 10 immortal fixed threads, while keeping each role isolated via
// dedicated limitedParallelism(2) views so slow application cleanup cannot
// starve protocol control or file I/O.
private val p2pBlockingIoDispatcher: CoroutineDispatcher =
    Dispatchers.IO.limitedParallelism(2)

private val p2pCleanupDispatcher: CoroutineDispatcher =
    Dispatchers.IO.limitedParallelism(2)

private val p2pApplicationCleanupDispatcher: CoroutineDispatcher =
    Dispatchers.IO.limitedParallelism(2)

private val p2pFileReadDispatcher: CoroutineDispatcher =
    Dispatchers.IO.limitedParallelism(2)

private val p2pProtocolDispatcher: CoroutineDispatcher =
    Dispatchers.IO.limitedParallelism(2)

internal actual fun blockingIoDispatcher(): CoroutineDispatcher = p2pBlockingIoDispatcher

internal actual fun blockingCleanupDispatcher(): CoroutineDispatcher = p2pCleanupDispatcher

internal actual fun blockingApplicationCleanupDispatcher(): CoroutineDispatcher =
    p2pApplicationCleanupDispatcher

internal actual fun blockingFileReadDispatcher(): CoroutineDispatcher = p2pFileReadDispatcher

internal actual fun blockingProtocolDispatcher(): CoroutineDispatcher = p2pProtocolDispatcher
