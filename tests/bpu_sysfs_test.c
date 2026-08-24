#include <assert.h>
#include <errno.h>
#include <stdio.h>

#include "bpu_sysfs.h"

int main(int argc, char **argv)
{
    struct bpu_sysfs_core_stat core0;
    struct bpu_sysfs_core_stat core1;
    __u64 value = 0;

    if (argc != 2) {
        fprintf(stderr, "usage: %s <fixture-root>\n", argv[0]);
        return 2;
    }

    assert(bpu_parse_u64_text(" 42\n", &value) == 0);
    assert(value == 42);
    assert(bpu_parse_u64_text("-1", &value) == -ERANGE);
    assert(bpu_parse_u64_text("12x", &value) == -EINVAL);

    assert(bpu_sysfs_read_core(argv[1], 0, 1234, &core0) == 0);
    assert(core0.sample_ts_ns == 1234);
    assert(core0.ratio == 37);
    assert(core0.queue == 4);
    assert(core0.cur_freq == 800000000ULL);
    assert(core0.valid_mask == (BPU_SYSFS_VALID_RATIO |
                                BPU_SYSFS_VALID_QUEUE |
                                BPU_SYSFS_VALID_FREQ));

    assert(bpu_sysfs_read_core(argv[1], 1, 5678, &core1) == 0);
    assert(core1.sample_ts_ns == 5678);
    assert(core1.ratio == 0);
    assert(core1.valid_mask == BPU_SYSFS_VALID_RATIO);
    return 0;
}
