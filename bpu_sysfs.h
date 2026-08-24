#ifndef __BPU_SYSFS_H__
#define __BPU_SYSFS_H__

#include "data.h"

int bpu_parse_u64_text(const char *text, __u64 *value);

int bpu_sysfs_read_core(const char *sysfs_root, __u32 core_id,
                        __u64 sample_ts_ns,
                        struct bpu_sysfs_core_stat *stat);

#endif /* __BPU_SYSFS_H__ */
