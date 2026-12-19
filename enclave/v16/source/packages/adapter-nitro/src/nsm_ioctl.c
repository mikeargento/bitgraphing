#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include <errno.h>

#define NSM_MAGIC              0x0A
#define NSM_REQUEST_MAX_SIZE   0x1000
#define NSM_RESPONSE_MAX_SIZE  0x3000

struct nsm_iovec { uint64_t addr; uint64_t len; };
struct nsm_raw   { struct nsm_iovec request; struct nsm_iovec response; };

#define NSM_IOCTL_RAW  _IOWR(NSM_MAGIC, 0x0, struct nsm_raw)

int main(void) {
    static uint8_t req[NSM_REQUEST_MAX_SIZE];
    static uint8_t res[NSM_RESPONSE_MAX_SIZE];
    size_t rlen = 0; ssize_t n;
    while (rlen < NSM_REQUEST_MAX_SIZE) {
        n = read(0, req + rlen, NSM_REQUEST_MAX_SIZE - rlen);
        if (n < 0) { if (errno == EINTR) continue; perror("read"); return 1; }
        if (n == 0) break;
        rlen += (size_t)n;
    }
    if (!rlen) { fputs("empty\n", stderr); return 1; }
    int fd = open("/dev/nsm", O_RDWR | O_CLOEXEC);
    if (fd < 0) { perror("open"); return 1; }
    struct nsm_raw m = {
        { (uint64_t)(uintptr_t)req, (uint64_t)rlen },
        { (uint64_t)(uintptr_t)res, NSM_RESPONSE_MAX_SIZE }
    };
    if (ioctl(fd, NSM_IOCTL_RAW, &m)) {
        fprintf(stderr, "ioctl: %s\n", strerror(errno)); close(fd); return 1;
    }
    close(fd);
    size_t wlen = (size_t)m.response.len, wo = 0;
    while (wo < wlen) {
        n = write(1, res + wo, wlen - wo);
        if (n < 0) { if (errno == EINTR) continue; perror("write"); return 1; }
        wo += (size_t)n;
    }
    return 0;
}
