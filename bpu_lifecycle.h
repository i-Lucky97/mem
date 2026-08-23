#ifndef __BPU_LIFECYCLE_H__
#define __BPU_LIFECYCLE_H__

#include "data.h"

#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif

static __always_inline int bpu_duration_ns(__u64 begin_ns, __u64 end_ns,
                                           __u64 *duration_ns)
{
    if (!duration_ns)
        return 0;

    *duration_ns = 0;
    if (end_ns < begin_ns)
        return 0;

    *duration_ns = end_ns - begin_ns;
    return 1;
}

#endif /* __BPU_LIFECYCLE_H__ */
