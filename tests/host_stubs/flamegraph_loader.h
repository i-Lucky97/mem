#ifndef __HOST_TEST_FLAMEGRAPH_LOADER_H__
#define __HOST_TEST_FLAMEGRAPH_LOADER_H__

#include "data.h"

struct flamegraph_collector {
    int initialized;
};

int flamegraph_collector_init(struct flamegraph_collector *collector,
                              const char *bpf_obj_path);
int flamegraph_collector_collect(struct flamegraph_collector *collector,
                                 __u32 pid, int duration_sec, int frequency,
                                 int log_enabled);
void flamegraph_collector_destroy(struct flamegraph_collector *collector);

#endif /* __HOST_TEST_FLAMEGRAPH_LOADER_H__ */

