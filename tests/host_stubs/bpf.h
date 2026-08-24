#ifndef __HOST_TEST_BPF_H__
#define __HOST_TEST_BPF_H__

#include <stdint.h>

#define BPF_ANY 0
#define BPF_NOEXIST 1

int bpf_map_update_elem(int fd, const void *key, const void *value,
                        uint64_t flags);
int bpf_map_lookup_elem(int fd, const void *key, void *value);
int bpf_map_delete_elem(int fd, const void *key);

#endif /* __HOST_TEST_BPF_H__ */

