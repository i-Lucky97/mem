#ifndef __HOST_TEST_LIBBPF_H__
#define __HOST_TEST_LIBBPF_H__

#include <stdbool.h>
#include <stddef.h>

struct bpf_object;
struct bpf_program;
struct bpf_link;
struct ring_buffer;

typedef int (*ring_buffer_sample_fn)(void *ctx, void *data, size_t size);

struct bpf_object *bpf_object__open_file(const char *path,
                                         const void *open_opts);
int bpf_object__load(struct bpf_object *object);
void bpf_object__close(struct bpf_object *object);
struct bpf_program *bpf_object__find_program_by_name(
    const struct bpf_object *object, const char *name);
int bpf_object__find_map_fd_by_name(const struct bpf_object *object,
                                    const char *name);
struct bpf_link *bpf_program__attach_kprobe(const struct bpf_program *program,
                                            bool retprobe,
                                            const char *function_name);
struct bpf_link *bpf_program__attach_tracepoint(
    const struct bpf_program *program, const char *tracepoint_category,
    const char *tracepoint_name);
void bpf_link__destroy(struct bpf_link *link);
long libbpf_get_error(const void *pointer);

struct ring_buffer *ring_buffer__new(int map_fd,
                                     ring_buffer_sample_fn sample_callback,
                                     void *ctx, const void *opts);
int ring_buffer__poll(struct ring_buffer *ring_buffer, int timeout_ms);
void ring_buffer__free(struct ring_buffer *ring_buffer);

#endif /* __HOST_TEST_LIBBPF_H__ */

