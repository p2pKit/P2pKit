@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package dev.p2pkit.core.internal

import dev.p2pkit.core.Platform
import kotlinx.cinterop.alloc
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import platform.posix.CLOCK_UPTIME_RAW
import platform.posix.clock_gettime_nsec_np
import platform.posix.gettimeofday
import platform.posix.timeval

internal actual fun systemTimeMillis(): Long = memScoped {
    val tv = alloc<timeval>()
    gettimeofday(tv.ptr, null)
    tv.tv_sec.toLong() * 1_000L + tv.tv_usec.toLong() / 1_000L
}

internal actual fun monotonicTimeMillis(): Long =
    (clock_gettime_nsec_np(CLOCK_UPTIME_RAW.toUInt()) / 1_000_000uL).toLong()

internal actual fun currentPlatform(): Platform = Platform.IOS
