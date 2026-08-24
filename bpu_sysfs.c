#include "bpu_sysfs.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BPU_SYSFS_PATH_MAX 512

int bpu_parse_u64_text(const char *text, __u64 *value)
{
    const char *cursor;
    char *end;
    unsigned long long parsed;

    if (!text || !value)
        return -EINVAL;

    cursor = text;
    while (isspace((unsigned char)*cursor))
        cursor++;

    if (*cursor == '-')
        return -ERANGE;
    if (*cursor == '\0')
        return -EINVAL;

    errno = 0;
    parsed = strtoull(cursor, &end, 10);
    if (end == cursor)
        return -EINVAL;
    if (errno == ERANGE)
        return -ERANGE;

    while (isspace((unsigned char)*end))
        end++;
    if (*end != '\0')
        return -EINVAL;

    *value = (__u64)parsed;
    return 0;
}

static int read_u64_file(const char *path, __u64 *value)
{
    char buffer[128];
    FILE *stream;
    size_t count;
    int saved_errno;

    stream = fopen(path, "r");
    if (!stream)
        return -errno;

    count = fread(buffer, 1, sizeof(buffer) - 1, stream);
    if (ferror(stream)) {
        saved_errno = errno ? errno : EIO;
        fclose(stream);
        return -saved_errno;
    }
    buffer[count] = '\0';
    fclose(stream);
    return bpu_parse_u64_text(buffer, value);
}

static int make_path(char *path, size_t path_size, const char *format,
                     const char *root, __u32 core_id)
{
    int length = snprintf(path, path_size, format, root, core_id);

    if (length < 0 || (size_t)length >= path_size)
        return -ENAMETOOLONG;
    return 0;
}

static int read_current_frequency(const char *sysfs_root, __u32 core_id,
                                  __u64 *frequency)
{
    char directory_path[BPU_SYSFS_PATH_MAX];
    char frequency_path[BPU_SYSFS_PATH_MAX];
    struct dirent *entry;
    DIR *directory;
    int result = -ENOENT;

    result = make_path(directory_path, sizeof(directory_path),
                       "%s/bpu%u/devfreq", sysfs_root, core_id);
    if (result < 0)
        return result;

    directory = opendir(directory_path);
    if (!directory)
        return -errno;

    while ((entry = readdir(directory)) != NULL) {
        int length;

        if (strncmp(entry->d_name, "devfreq", 7) != 0)
            continue;

        length = snprintf(frequency_path, sizeof(frequency_path),
                          "%s/%s/cur_freq", directory_path, entry->d_name);
        if (length < 0 || (size_t)length >= sizeof(frequency_path)) {
            result = -ENAMETOOLONG;
            break;
        }

        result = read_u64_file(frequency_path, frequency);
        if (result == 0)
            break;
    }

    closedir(directory);
    return result;
}

int bpu_sysfs_read_core(const char *sysfs_root, __u32 core_id,
                        __u64 sample_ts_ns,
                        struct bpu_sysfs_core_stat *stat)
{
    char path[BPU_SYSFS_PATH_MAX];
    int result;

    if (!sysfs_root || !stat || core_id >= BPU_MAX_CORES)
        return -EINVAL;

    memset(stat, 0, sizeof(*stat));
    stat->sample_ts_ns = sample_ts_ns;
    stat->core_id = core_id;

    result = make_path(path, sizeof(path), "%s/bpu%u/ratio",
                       sysfs_root, core_id);
    if (result < 0)
        return result;
    if (read_u64_file(path, &stat->ratio) == 0)
        stat->valid_mask |= BPU_SYSFS_VALID_RATIO;

    result = make_path(path, sizeof(path), "%s/bpu%u/queue",
                       sysfs_root, core_id);
    if (result < 0)
        return result;
    if (read_u64_file(path, &stat->queue) == 0)
        stat->valid_mask |= BPU_SYSFS_VALID_QUEUE;

    if (read_current_frequency(sysfs_root, core_id, &stat->cur_freq) == 0)
        stat->valid_mask |= BPU_SYSFS_VALID_FREQ;

    return stat->valid_mask ? 0 : -ENOENT;
}
