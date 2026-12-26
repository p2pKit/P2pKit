package dev.p2pkit.core.internal

internal actual fun systemTimeMillis(): Long = System.currentTimeMillis()

internal actual fun monotonicTimeMillis(): Long = System.nanoTime() / 1_000_000L
