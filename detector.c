
#include "detector.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define MAX_READ_BYTES (1024u * 1024u) /* first 1 MiB only */
#define CHUNK_SIZE 65536u

static double entropy_from_counts(const size_t counts[256], size_t total)
{
    if (total == 0)
        return 0.0;

    double h = 0.0;
    for (int i = 0; i < 256; i++) {
        if (counts[i] > 0) {
            double p = (double)counts[i] / (double)total;
            h -= p * log2(p);
        }
    }
    if (h < 0.0)
        h = 0.0;
    if (h > 8.0)
        h = 8.0;
    return h;
}

double shannon_entropy(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len == 0)
        return 0.0;

    size_t counts[256] = {0};
    for (size_t i = 0; i < len; i++)
        counts[buf[i]]++;

    return entropy_from_counts(counts, len);
}

int looks_encrypted(const char *path, double threshold)
{
    if (path == NULL)
        return -1;

    /* O_NOFOLLOW: fails with ELOOP on a symlink. O_NONBLOCK: don't hang on FIFOs. */
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return -1;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }

    size_t counts[256] = {0};
    size_t total = 0;
    uint8_t chunk[CHUNK_SIZE];

    while (total < MAX_READ_BYTES) {
        size_t want = MAX_READ_BYTES - total;
        if (want > CHUNK_SIZE)
            want = CHUNK_SIZE;

        ssize_t n = read(fd, chunk, want);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            return -1;
        }
        if (n == 0)
            break;

        for (ssize_t i = 0; i < n; i++)
            counts[chunk[i]]++;
        total += (size_t)n;
    }
    close(fd);

    if (total == 0)
        return 0; /* empty file */

    return entropy_from_counts(counts, total) >= threshold ? 1 : 0;
}

size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max)
{
    if (dir == NULL || flagged == NULL || max == 0)
        return 0;

    DIR *d = opendir(dir);
    if (d == NULL)
        return 0;

    size_t count = 0;
    size_t dir_len = strlen(dir);
    struct dirent *ent;

    while (count < max && (ent = readdir(d)) != NULL) {
        const char *name = ent->d_name;
        if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0)
            continue;

        int need_slash = (dir_len > 0 && dir[dir_len - 1] != '/');
        size_t size = dir_len + (size_t)need_slash + strlen(name) + 1;
        char *full = malloc(size);
        if (full == NULL)
            continue;
        snprintf(full, size, "%s%s%s", dir, need_slash ? "/" : "", name);

        struct stat st;
        if (lstat(full, &st) != 0 || !S_ISREG(st.st_mode)) {
            free(full); /* symlink, directory, or other: skip */
            continue;
        }

        if (looks_encrypted(full, threshold) == 1) {
            flagged[count++] = full; /* caller frees */
        } else {
            free(full);
        }
    }

    closedir(d);
    return count;
}


