package dev.p2pkit.core.internal

/**
 * One-copy, read-only collection snapshots used at public ownership boundaries.
 *
 * Kotlin's standard `List`, `Set`, and `Map` types are read-only interfaces,
 * but `toList()`/`toSet()`/`toMap()` may still return a mutable implementation.
 * These wrappers never expose their private backing storage. Kotlin mutable
 * casts therefore fail where the runtime can distinguish them, and Java
 * mutation methods fail with [UnsupportedOperationException].
 */
internal fun <E> immutableListSnapshot(source: Iterable<E>): List<E> =
    ImmutableSnapshotList(source.toList())

internal fun <E> immutableSetSnapshot(source: Iterable<E>): Set<E> =
    ImmutableSnapshotSet(LinkedHashSet<E>().apply { addAll(source) })

internal fun <K, V> immutableMapSnapshot(source: Map<K, V>): Map<K, V> {
    val copy = LinkedHashMap<K, V>(source.size)
    copy.putAll(source)
    return ImmutableSnapshotMap(copy)
}

private class ImmutableSnapshotList<E>(
    private val elements: List<E>
) : AbstractList<E>() {
    override val size: Int get() = elements.size
    override fun get(index: Int): E = elements[index]
}

private class ImmutableSnapshotSet<E>(
    private val backing: LinkedHashSet<E>
) : AbstractSet<E>() {
    override val size: Int get() = backing.size
    override fun contains(element: E): Boolean = backing.contains(element)
    override fun iterator(): Iterator<E> = SnapshotIterator(backing.iterator())
}

private class ImmutableSnapshotMap<K, V>(
    private val backing: LinkedHashMap<K, V>
) : AbstractMap<K, V>() {
    override val size: Int get() = backing.size
    override fun containsKey(key: K): Boolean = backing.containsKey(key)
    override fun get(key: K): V? = backing[key]
    override val entries: Set<Map.Entry<K, V>> by lazy(LazyThreadSafetyMode.PUBLICATION) {
        val copied = LinkedHashSet<Map.Entry<K, V>>(backing.size)
        for ((key, value) in backing) {
            copied.add(ImmutableSnapshotEntry(key, value))
        }
        ImmutableSnapshotSet(copied)
    }
}

private class ImmutableSnapshotEntry<K, V>(
    override val key: K,
    override val value: V
) : Map.Entry<K, V> {
    override fun equals(other: Any?): Boolean =
        other is Map.Entry<*, *> && key == other.key && value == other.value

    override fun hashCode(): Int = (key?.hashCode() ?: 0) xor (value?.hashCode() ?: 0)

    override fun toString(): String = "$key=$value"
}

private class SnapshotIterator<E>(
    private val delegate: Iterator<E>
) : Iterator<E> {
    override fun hasNext(): Boolean = delegate.hasNext()
    override fun next(): E = delegate.next()
}
