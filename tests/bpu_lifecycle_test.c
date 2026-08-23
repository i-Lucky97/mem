#include <assert.h>

#include "bpu_lifecycle.h"

int main(void)
{
    __u64 duration = 99;

    assert(bpu_duration_ns(100, 150, &duration) == 1);
    assert(duration == 50);

    duration = 99;
    assert(bpu_duration_ns(100, 100, &duration) == 1);
    assert(duration == 0);

    duration = 99;
    assert(bpu_duration_ns(150, 100, &duration) == 0);
    assert(duration == 0);

    assert(bpu_duration_ns(100, 150, NULL) == 0);
    return 0;
}
