#include "p2pkit_lan_socket.h"

#ifndef __APPLE__
#error "This implementation requires Darwin IP_BOUND_IF and SO_NOSIGPIPE"
#endif

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <netinet/tcp_fsm.h>
#include <poll.h>
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

typedef struct {
    uint64_t token;
    int fd;
    uint32_t users;
    bool closing;
} owned_socket;

#define P2P_LAN_SLOT_BITS 10u
#define P2P_LAN_SLOT_MASK ((1u << P2P_LAN_SLOT_BITS) - 1u)
#define P2P_LAN_MAX_GENERATION (UINT64_MAX >> P2P_LAN_SLOT_BITS)

_Static_assert(P2P_LAN_SOCKET_MAX_HANDLES == (1u << P2P_LAN_SLOT_BITS),
    "P2P_LAN_SLOT_BITS must exactly cover P2P_LAN_SOCKET_MAX_HANDLES");

static pthread_mutex_t registry_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t registry_changed = PTHREAD_COND_INITIALIZER;
static owned_socket registry[P2P_LAN_SOCKET_MAX_HANDLES];
static uint64_t next_generation = 1;
static uint32_t next_slot_hint = 0;

uint32_t p2p_lan_socket_abi(void) { return P2P_LAN_SOCKET_ABI; }

static int32_t own_acquired(int fd, uint64_t *handle, owned_socket **out_slot) {
    int32_t result = EMFILE;
    *out_slot = NULL;
    pthread_mutex_lock(&registry_lock);
    if (next_generation != 0 && next_generation <= P2P_LAN_MAX_GENERATION) {
        for (uint32_t offset = 0; offset < P2P_LAN_SOCKET_MAX_HANDLES; ++offset) {
            uint32_t i = (next_slot_hint + offset) & P2P_LAN_SLOT_MASK;
            if (registry[i].token == 0) {
                uint64_t token = (next_generation++ << P2P_LAN_SLOT_BITS) | (uint64_t)i;
                registry[i] = (owned_socket){ .token = token, .fd = fd, .users = 1 };
                next_slot_hint = (i + 1u) & P2P_LAN_SLOT_MASK;
                *handle = token;
                *out_slot = &registry[i];
                result = 0;
                break;
            }
        }
    }
    pthread_mutex_unlock(&registry_lock);
    return result;
}

static void retire_empty_acquired(owned_socket *slot) {
    pthread_mutex_lock(&registry_lock);
    if (slot->closing) {
        slot->users--;
        if (slot->users == 0) pthread_cond_broadcast(&registry_changed);
        pthread_mutex_unlock(&registry_lock);
        return;
    }
    slot->closing = true;
    slot->users--;
    while (slot->users != 0) pthread_cond_wait(&registry_changed, &registry_lock);
    memset(slot, 0, sizeof(*slot));
    pthread_mutex_unlock(&registry_lock);
}

static owned_socket *acquire_locked(uint64_t token) {
    if (token == 0) return NULL;
    owned_socket *slot = &registry[(uint32_t)(token & P2P_LAN_SLOT_MASK)];
    if (slot->token == token && !slot->closing && slot->users != UINT32_MAX) {
        slot->users++;
        return slot;
    }
    return NULL;
}

static owned_socket *acquire(uint64_t token) {
    pthread_mutex_lock(&registry_lock);
    owned_socket *found = acquire_locked(token);
    pthread_mutex_unlock(&registry_lock);
    return found;
}

static void release(owned_socket *slot) {
    pthread_mutex_lock(&registry_lock);
    slot->users--;
    if (slot->users == 0) pthread_cond_broadcast(&registry_changed);
    pthread_mutex_unlock(&registry_lock);
}

#ifdef P2P_LAN_SOCKET_TESTING
extern int32_t p2p_lan_test_configure_error(void);
extern void p2p_lan_test_poll_leased(void);
#endif

static int32_t configure(int fd) {
#ifdef P2P_LAN_SOCKET_TESTING
    int32_t injected = p2p_lan_test_configure_error();
    if (injected != 0) return injected;
#endif
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) return errno;
    flags = fcntl(fd, F_GETFD);
    if (flags < 0 || fcntl(fd, F_SETFD, flags | FD_CLOEXEC) < 0) return errno;
    int enabled = 1;
    return setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof(enabled)) == 0 ? 0 : errno;
}

static int32_t bound_interface(int fd, uint32_t *index) {
    unsigned int actual = 0;
    socklen_t size = sizeof(actual);
    if (getsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &actual, &size) < 0) return errno;
    if (size != sizeof(actual) || actual == 0) return EPROTO;
    *index = actual;
    return 0;
}

static struct sockaddr_in endpoint(const uint8_t address[4], uint16_t port) {
    struct sockaddr_in value = { .sin_len = sizeof(value), .sin_family = AF_INET, .sin_port = htons(port) };
    memcpy(&value.sin_addr, address, 4);
    return value;
}

int32_t p2p_lan_socket_open(uint32_t interface_index, uint64_t *handle) {
    if (handle == NULL) return EINVAL;
    *handle = 0;
    char name[IF_NAMESIZE];
    if (interface_index == 0 || if_indextoname(interface_index, name) == NULL) return ENXIO;
    /* Reserve registry ownership before creating a descriptor. Exhaustion cannot strand an
     * unregistered descriptor, even when cleanup itself fails. An empty reservation is closeable. */
    owned_socket *slot = NULL;
    int32_t result = own_acquired(-1, handle, &slot);
    if (result != 0) return result;
    int fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (fd < 0) {
        result = errno;
        release(slot);
        return result;
    }
    pthread_mutex_lock(&registry_lock);
    slot->fd = fd;
    pthread_mutex_unlock(&registry_lock);
    result = configure(fd);
    if (result == 0 && setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &interface_index, sizeof(interface_index)) < 0) {
        result = errno;
    }
    uint32_t actual = 0;
    if (result == 0) result = bound_interface(fd, &actual);
    if (result == 0 && actual != interface_index) result = EPROTO;
    release(slot);
    return result;
}

int32_t p2p_lan_socket_bind(uint64_t handle, const uint8_t address[4], uint16_t port) {
    if (address == NULL) return EINVAL;
    if (address[0] == 0) return EADDRNOTAVAIL; /* Never a wildcard listener. */
    owned_socket *slot = acquire(handle);
    if (slot == NULL) return EBADF;
    struct sockaddr_in value = endpoint(address, port);
    int32_t result = bind(slot->fd, (struct sockaddr *)&value, sizeof(value)) == 0 ? 0 : errno;
    release(slot);
    return result;
}

static int32_t require_explicit_binding(int fd) {
    struct sockaddr_in value;
    socklen_t size = sizeof(value);
    if (getsockname(fd, (struct sockaddr *)&value, &size) < 0) return errno;
    if (size != sizeof(value) || value.sin_family != AF_INET || value.sin_port == 0 ||
        value.sin_addr.s_addr == INADDR_ANY) return EADDRNOTAVAIL;
    return 0;
}

int32_t p2p_lan_socket_listen(uint64_t handle, int32_t backlog) {
    if (backlog < 1 || backlog > 128) return EINVAL;
    owned_socket *slot = acquire(handle);
    if (slot == NULL) return EBADF;
    int32_t result = require_explicit_binding(slot->fd);
    if (result == 0 && listen(slot->fd, backlog) < 0) result = errno;
    release(slot);
    return result;
}

int32_t p2p_lan_socket_accept(uint64_t listener, uint64_t *child) {
    if (child == NULL) return EINVAL;
    *child = 0;
    owned_socket *slot = acquire(listener);
    if (slot == NULL) return EBADF;
    uint32_t expected = 0;
    int32_t result = bound_interface(slot->fd, &expected);
    owned_socket *accepted = NULL;
    uint64_t reserved = 0;
    if (result == 0) result = own_acquired(-1, &reserved, &accepted);
    if (result != 0) { release(slot); return result; }
    int fd = accept(slot->fd, NULL, NULL);
    if (fd < 0) {
        result = errno;
        /* Empty reservation: there is no OS descriptor to release and no cleanup guess. */
        retire_empty_acquired(accepted);
        release(slot);
        return result;
    }
    *child = reserved;
    pthread_mutex_lock(&registry_lock);
    accepted->fd = fd;
    pthread_mutex_unlock(&registry_lock);
    result = configure(fd);
    uint32_t actual = 0;
    if (result == 0) result = bound_interface(fd, &actual);
    /* Verify inherited scope; do NOT repair a child after an unscoped accept. */
    if (result == 0 && actual != expected) result = EPROTO;
    release(accepted);
    release(slot);
    return result;
}

int32_t p2p_lan_socket_connect(uint64_t handle, const uint8_t address[4], uint16_t port) {
    if (address == NULL || port == 0 || address[0] == 0) return EINVAL;
    owned_socket *slot = acquire(handle);
    if (slot == NULL) return EBADF;
    struct sockaddr_in value = endpoint(address, port);
    int32_t result = require_explicit_binding(slot->fd);
    if (result == 0 && connect(slot->fd, (struct sockaddr *)&value, sizeof(value)) < 0) result = errno;
    release(slot);
    return result;
}

int32_t p2p_lan_socket_connected(uint64_t handle) {
    owned_socket *slot = acquire(handle);
    if (slot == NULL) return EBADF;
    int pending = 0;
    socklen_t size = sizeof(pending);
    int32_t result = getsockopt(slot->fd, SOL_SOCKET, SO_ERROR, &pending, &size) == 0 ? pending : errno;
    if (result == 0 && size != sizeof(pending)) result = EPROTO;
    struct sockaddr_in peer;
    size = sizeof(peer);
    if (result == 0 && getpeername(slot->fd, (struct sockaddr *)&peer, &size) < 0) result = errno;
    release(slot);
    return result;
}

int32_t p2p_lan_socket_endpoint(uint64_t handle, int32_t remote, uint8_t address[4], uint16_t *port) {
    if (address == NULL || port == NULL) return EINVAL;
    memset(address, 0, 4);
    *port = 0;
    if (remote != 0 && remote != 1) return EINVAL;
    owned_socket *slot = acquire(handle);
    if (slot == NULL) return EBADF;
    struct sockaddr_in value;
    socklen_t size = sizeof(value);
    int rc = remote ? getpeername(slot->fd, (struct sockaddr *)&value, &size) :
        getsockname(slot->fd, (struct sockaddr *)&value, &size);
    int32_t result = rc == 0 ? 0 : errno;
    if (result == 0 && (size != sizeof(value) || value.sin_family != AF_INET)) result = EPROTO;
    if (result == 0) {
        memcpy(address, &value.sin_addr, 4);
        *port = ntohs(value.sin_port);
    }
    release(slot);
    return result;
}

int32_t p2p_lan_socket_bound_interface(uint64_t handle, uint32_t *interface_index) {
    if (interface_index == NULL) return EINVAL;
    *interface_index = 0;
    owned_socket *slot = acquire(handle);
    if (slot == NULL) return EBADF;
    int32_t result = bound_interface(slot->fd, interface_index);
    release(slot);
    return result;
}

int32_t p2p_lan_socket_option(uint64_t handle, int32_t option, int32_t enabled) {
    if (option < 1 || option > 4 || (enabled != 0 && enabled != 1) || (option >= 3 && !enabled)) return EINVAL;
    owned_socket *slot = acquire(handle);
    if (slot == NULL) return EBADF;
    int32_t result;
    if (option == 4) {
        // The lab needs room for less than one negotiated segment on the exact connected fd.
        // TCP can stop sending full segments with a small nonzero residual window.
        struct tcp_connection_info info = {0};
        socklen_t length = sizeof(info);
        if (getsockopt(slot->fd, IPPROTO_TCP, TCP_CONNECTION_INFO, &info, &length) != 0) result = errno;
        else if (length < offsetof(struct tcp_connection_info, tcpi_rcv_wnd) + sizeof(info.tcpi_rcv_wnd) ||
            info.tcpi_state != TCPS_ESTABLISHED || info.tcpi_maxseg == 0) {
            result = EINVAL;
        } else result = info.tcpi_rcv_wnd < info.tcpi_maxseg ? 0 : EAGAIN;
    } else {
        int value = option == 3 ? 65536 : enabled;
        int name = option == 3 ? SO_RCVBUF : (option == 1 ? SO_REUSEADDR : TCP_NODELAY);
        result = setsockopt(slot->fd, option == 2 ? IPPROTO_TCP : SOL_SOCKET,
            name, &value, sizeof(value)) == 0 ? 0 : errno;
    }
    release(slot);
    return result;
}

int32_t p2p_lan_socket_read(uint64_t handle, uint8_t *bytes, uint32_t length, uint32_t *count) {
    if (count == NULL) return EINVAL;
    *count = 0;
    if (bytes == NULL || length == 0 || length > P2P_LAN_SOCKET_MAX_BYTES) return EINVAL;
    owned_socket *slot = acquire(handle);
    if (slot == NULL) return EBADF;
    ssize_t size = recv(slot->fd, bytes, length, 0);
    int32_t result = size >= 0 ? 0 : errno;
    if (size >= 0) *count = (uint32_t)size;
    release(slot);
    return result;
}

int32_t p2p_lan_socket_write(uint64_t handle, const uint8_t *bytes, uint32_t length, uint32_t *count) {
    if (count == NULL) return EINVAL;
    *count = 0;
    if (bytes == NULL || length == 0 || length > P2P_LAN_SOCKET_MAX_BYTES) return EINVAL;
    owned_socket *slot = acquire(handle);
    if (slot == NULL) return EBADF;
    ssize_t size = send(slot->fd, bytes, length, 0); /* SO_NOSIGPIPE is already set on this descriptor. */
    int32_t result = size >= 0 ? 0 : errno;
    if (size >= 0) *count = (uint32_t)size;
    release(slot);
    return result;
}

int32_t p2p_lan_socket_poll(uint64_t handle, int32_t writable, int32_t timeout_ms, int32_t *ready) {
    if (ready == NULL) return EINVAL;
    *ready = 0;
    if ((writable != 0 && writable != 1) || timeout_ms < 0 || timeout_ms > 100) return EINVAL;
    owned_socket *slot = acquire(handle);
    if (slot == NULL) return EBADF;
#ifdef P2P_LAN_SOCKET_TESTING
    p2p_lan_test_poll_leased();
#endif
    struct pollfd row = { .fd = slot->fd, .events = writable ? POLLOUT : POLLIN };
    int rc = poll(&row, 1, timeout_ms);
    int32_t result = rc >= 0 ? 0 : errno;
    if (rc > 0) {
        if (row.revents & POLLNVAL) result = EBADF;
        else if (row.revents & (row.events | POLLERR | POLLHUP)) *ready = 1;
    }
    release(slot);
    return result;
}

int32_t p2p_lan_socket_close(uint64_t handle) {
    pthread_mutex_lock(&registry_lock);
    owned_socket *slot = NULL;
    if (handle != 0) {
        owned_socket *candidate = &registry[(uint32_t)(handle & P2P_LAN_SLOT_MASK)];
        if (candidate->token == handle && !candidate->closing) slot = candidate;
    }
    if (slot == NULL) { pthread_mutex_unlock(&registry_lock); return EBADF; }
    slot->closing = true;
    while (slot->users != 0) pthread_cond_wait(&registry_changed, &registry_lock);
    int fd = slot->fd;
    pthread_mutex_unlock(&registry_lock);
    int32_t result = fd < 0 || close(fd) == 0 ? 0 : errno;
    pthread_mutex_lock(&registry_lock);
    if (result == 0) memset(slot, 0, sizeof(*slot));
    /* Failure stays quarantined; never guess whether an interrupted close recycled fd. */
    pthread_mutex_unlock(&registry_lock);
    return result;
}

int32_t p2p_lan_socket_wake_open(uint64_t handles[2]) {
    if (handles == NULL) return EINVAL;
    handles[0] = 0; handles[1] = 0;
    owned_socket *first = NULL, *second = NULL;
    int32_t result = own_acquired(-1, &handles[0], &first);
    if (result != 0) return result;
    result = own_acquired(-1, &handles[1], &second);
    if (result != 0) {
        retire_empty_acquired(first);
        handles[0] = 0;
        return result;
    }
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, pair) < 0) result = errno;
    else {
        pthread_mutex_lock(&registry_lock);
        first->fd = pair[0]; second->fd = pair[1];
        pthread_mutex_unlock(&registry_lock);
        result = configure(pair[0]);
        if (result == 0) result = configure(pair[1]);
    }
    release(second); release(first);
    return result;
}

int32_t p2p_lan_socket_wake(uint64_t handle) {
    owned_socket *slot = acquire(handle);
    if (slot == NULL) return EBADF;
    const unsigned char signal = 1;
    ssize_t count;
    do { count = send(slot->fd, &signal, 1, 0); } while (count < 0 && errno == EINTR);
    int32_t result = count == 1 || (count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) ? 0 :
        (count < 0 ? errno : EIO);
    release(slot);
    return result;
}

int32_t p2p_lan_socket_poll_many(uint64_t wake, const uint64_t *handles, const int32_t *operations,
    uint32_t count, int32_t *ready) {
    if (count > P2P_LAN_SOCKET_MAX_HANDLES || handles == NULL || operations == NULL || ready == NULL) return EINVAL;
    memset(ready, 0, count * sizeof(*ready));
    for (uint32_t i = 0; i < count; ++i) if (operations[i] < 1 || operations[i] > 3) return EINVAL;
    owned_socket *leases[P2P_LAN_SOCKET_MAX_HANDLES] = {0};
    struct pollfd rows[P2P_LAN_SOCKET_MAX_HANDLES + 1] = {0};
    int timeout = 1000;
    pthread_mutex_lock(&registry_lock);
    owned_socket *signal = acquire_locked(wake);
    if (signal == NULL) {
        pthread_mutex_unlock(&registry_lock);
        return EBADF;
    }
    rows[0] = (struct pollfd){ .fd = signal->fd, .events = POLLIN };
    for (uint32_t i = 0; i < count; ++i) {
        leases[i] = acquire_locked(handles[i]);
        rows[i + 1].fd = leases[i] == NULL ? -1 : leases[i]->fd;
        rows[i + 1].events = (short)(((operations[i] & 1) ? POLLIN : 0) | ((operations[i] & 2) ? POLLOUT : 0));
        if (leases[i] == NULL) { ready[i] = operations[i]; timeout = 0; }
    }
    pthread_mutex_unlock(&registry_lock);
#ifdef P2P_LAN_SOCKET_TESTING
    p2p_lan_test_poll_leased();
#endif
    int polled = poll(rows, (nfds_t)count + 1, timeout);
    int32_t result = polled < 0 && errno != EINTR ? errno : 0;
    if (result == 0 && (rows[0].revents & (POLLERR | POLLHUP | POLLNVAL))) result = EIO;
    if (result == 0 && (rows[0].revents & POLLIN)) {
        unsigned char ignored[128];
        for (unsigned int drained = 0; drained < 256; ++drained) {
            ssize_t n = recv(signal->fd, ignored, sizeof(ignored), 0);
            if (n >= 0) continue;
            if (errno == EINTR) continue;
            if (errno != EAGAIN && errno != EWOULDBLOCK) result = errno;
            break;
        }
    }
    if (result == 0) for (uint32_t i = 0; i < count; ++i) {
        short events = rows[i + 1].revents;
        if (events & POLLIN) ready[i] |= 1;
        if (events & POLLOUT) ready[i] |= 2;
        if (events & (POLLERR | POLLHUP | POLLNVAL)) ready[i] = operations[i];
    }
    pthread_mutex_lock(&registry_lock);
    bool drained_any = false;
    for (uint32_t i = 0; i < count; ++i) {
        if (leases[i] != NULL && --leases[i]->users == 0) drained_any = true;
    }
    if (--signal->users == 0) drained_any = true;
    if (drained_any) pthread_cond_broadcast(&registry_changed);
    pthread_mutex_unlock(&registry_lock);
    return result;
}
