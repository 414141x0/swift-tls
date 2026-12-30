// CTLSNet/include/tlsnet.h
// Strictly POSIX libSystem socket, file, loopback OAuth listener, and wall-clock helpers
// annotated with __sized_by / __noescape for safe RawSpan / MutableRawSpan Embedded Swift calls.

#pragma once

#include <arpa/inet.h>
#include <crt_externs.h>
#include <errno.h>
#include <fcntl.h>
#include <lifetimebound.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <ptrcheck.h>
#include <spawn.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static inline bool tls_is_cstr(const char *__sized_by(n) s __noescape, long n) {
    return n > 0 && s[n - 1] == 0;
}

/// Returns current UNIX epoch time in seconds.
static inline int64_t tls_wall_time_seconds(void) {
    return (int64_t)time(NULL);
}

/// Connects a POSIX TCP socket to `host:port` with a 10s I/O timeout.
static inline int tls_tcp_connect(
    const char *__sized_by(host_len) host __noescape,
    long host_len,
    uint16_t port
) {
    if (!tls_is_cstr(host, host_len)) return -1;

    char port_str[8];
    char tmp[8];
    int p = (int)port;
    int idx = 0;
    if (p == 0) {
        tmp[idx++] = '0';
    } else {
        while (p > 0 && idx < 7) {
            tmp[idx++] = (char)('0' + (p % 10));
            p /= 10;
        }
    }
    for (int i = 0; i < idx; i++) port_str[i] = tmp[idx - 1 - i];
    port_str[idx] = 0;

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo *res = NULL;
    if (getaddrinfo(host, port_str, &hints, &res) != 0 || !res) return -1;

    int fd = -1;
    for (struct addrinfo *rp = res; rp != NULL; rp = rp->ai_next) {
        fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (fd < 0) continue;
        struct timeval tv = {.tv_sec = 10, .tv_usec = 0};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
        if (connect(fd, rp->ai_addr, rp->ai_addrlen) == 0) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

static inline long tls_fd_write(int fd, const void *__sized_by(n) buf __noescape, long n) {
    long r;
    do { r = write(fd, buf, (size_t)n); } while (r < 0 && errno == EINTR);
    return r;
}

static inline long tls_fd_read(int fd, void *__sized_by(n) buf __noescape, long n) {
    long r;
    do { r = read(fd, buf, (size_t)n); } while (r < 0 && errno == EINTR);
    return r;
}

/// Polls `fd` for readability (`POLLIN`) up to `timeout_ms` milliseconds (`-1` waits indefinitely).
/// Returns `> 0` when readable/EOF, `0` on timeout, `< 0` on error.
static inline int tls_fd_poll(int fd, int timeout_ms) {
    if (fd < 0) return -1;
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    int r;
    do { r = poll(&pfd, 1, timeout_ms); } while (r < 0 && errno == EINTR);
    if (r > 0 && (pfd.revents & (POLLERR | POLLNVAL))) return -1;
    return r;
}

/// Updates socket receive and send timeouts in milliseconds (`0` disables the socket timeout).
static inline void tls_tcp_set_timeouts(int fd, int rcv_ms, int snd_ms) {
    if (fd < 0) return;
    struct timeval rtv = {.tv_sec = rcv_ms / 1000, .tv_usec = (rcv_ms % 1000) * 1000};
    struct timeval stv = {.tv_sec = snd_ms / 1000, .tv_usec = (snd_ms % 1000) * 1000};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rtv, sizeof(rtv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &stv, sizeof(stv));
}

static inline void tls_fd_close(int fd) {
    if (fd >= 0) close(fd);
}

/// Reads up to `out_cap` bytes from a POSIX file path (e.g. `/etc/ssl/cert.pem`) into `out_buf`.
static inline long tls_read_file(
    const char *__sized_by(path_len) path __noescape,
    long path_len,
    void *__sized_by(out_cap) out_buf __noescape,
    long out_cap
) {
    if (!tls_is_cstr(path, path_len) || out_cap <= 0) return -1;
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -2;
    uint8_t *dst = (uint8_t *)out_buf;
    long total = 0;
    while (total < out_cap) {
        long n = read(fd, dst + total, (size_t)(out_cap - total));
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -3;
        }
        if (n == 0) break;
        total += n;
    }
    close(fd);
    return total;
}

/// Binds an ephemeral TCP listener on `127.0.0.1:0` for OAuth 2.0 loopback callbacks.
/// Returns the listening fd (>= 0) and writes the assigned big-endian port into `out_port[0..1]`.
static inline int tls_loopback_listen(void *__sized_by(out_len) out_port __noescape, long out_len) {
    if (out_len < 2) return -1;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(fd, 4) != 0) {
        close(fd);
        return -1;
    }
    socklen_t len = sizeof(addr);
    if (getsockname(fd, (struct sockaddr *)&addr, &len) != 0) {
        close(fd);
        return -1;
    }
    uint16_t port = ntohs(addr.sin_port);
    uint8_t *dst = (uint8_t *)out_port;
    dst[0] = (uint8_t)((port >> 8) & 0xFF);
    dst[1] = (uint8_t)(port & 0xFF);
    struct timeval tv = {.tv_sec = 120, .tv_usec = 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    return fd;
}

/// Accepts one loopback HTTP callback request, writes the raw HTTP request into `out_req`,
/// sends `response` back to the browser, and closes the client socket.
static inline long tls_loopback_accept_http(
    int listen_fd,
    void *__sized_by(out_cap) out_req __noescape,
    long out_cap,
    const void *__sized_by(resp_len) response __noescape,
    long resp_len
) {
    if (listen_fd < 0 || out_cap <= 0) return -1;
    int client = accept(listen_fd, NULL, NULL);
    if (client < 0) return -2;
    struct timeval tv = {.tv_sec = 5, .tv_usec = 0};
    setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    long n = read(client, out_req, (size_t)out_cap);
    if (resp_len > 0) {
        (void)write(client, response, (size_t)resp_len);
    }
    close(client);
    return n;
}

/// Opens a URL in the user's default browser via POSIX `posix_spawn("/usr/bin/open", ...)`.
static inline bool tls_open_browser(const char *__sized_by(url_len) url __noescape, long url_len) {
    if (!tls_is_cstr(url, url_len)) return false;
    char *argv[] = {(char *)"/usr/bin/open", (char *)url, NULL};
    pid_t pid = -1;
    int err = posix_spawn(&pid, "/usr/bin/open", NULL, NULL, argv, *_NSGetEnviron());
    if (err != 0 || pid < 0) return false;
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}
