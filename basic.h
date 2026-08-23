#ifndef __BASIC_H__
#define __BASIC_H__
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <errno.h>
#include <stdbool.h>
#include <sys/types.h>
#include <bits/types.h>
#include <time.h>
#define MAX_PIDS 1024

 static int scan_asw_tgids(const char *asw_dir, __u32 *out, int max)
{
    DIR *proc = opendir("/proc");
    if (!proc) return 0;

    int count = 0;
    struct dirent *de;
    while ((de = readdir(proc)) != NULL && count < max) {
        /* 只处理数字目录（即 PID） */
        char *endp;
        long pid = strtol(de->d_name, &endp, 10);
        if (*endp != '\0' || pid <= 0)
            continue;

        char exe_path[64];
        snprintf(exe_path, sizeof(exe_path), "/proc/%ld/exe", pid);

        char target[512] = {};
        ssize_t len = readlink(exe_path, target, sizeof(target) - 1);
        if (len <= 0)
            continue;
        target[len] = '\0';

        if (strstr(target, asw_dir) != NULL)
            out[count++] = (__u32)pid;
    }
    closedir(proc);
    return count;
}

static int scan_asw_pids(const char *asw_dir, __u32 *out, int max)
{
    DIR *proc = opendir("/proc");
    if (!proc) return 0;

    int count = 0;
    struct dirent *de;

    while ((de = readdir(proc)) != NULL && count < max) {
        char *endp;
        long pid = strtol(de->d_name, &endp, 10);
        if (*endp != '\0' || pid <= 0)
            continue;

        /* 2. 读取 /proc/[PID]/exe 软链接，检查是否匹配 asw_dir */
        char exe_path[64];
        snprintf(exe_path, sizeof(exe_path), "/proc/%ld/exe", pid);

        char target[512] = {};
        ssize_t len = readlink(exe_path, target, sizeof(target) - 1);
        if (len <= 0)
            continue;
        target[len] = '\0';

        /* 3. 如果路径匹配，则深入 /proc/[PID]/task 获取所有线程 TID */
        if (strstr(target, asw_dir) != NULL) {
            char task_path[64];
            snprintf(task_path, sizeof(task_path), "/proc/%ld/task", pid);

            DIR *task_dir = opendir(task_path);
            if (task_dir) {
                struct dirent *tde;
                while ((tde = readdir(task_dir)) != NULL && count < max) {
                    char *tendp;
                    long tid = strtol(tde->d_name, &tendp, 10);
                    /* 保存合法数字线程 ID */
                    if (*tendp == '\0' && tid > 0) {
                        out[count++] = (__u32)tid;
                    }
                }
                closedir(task_dir);
            } else {
                /* 防御兜底：若打开 task 目录失败，至少把主线程 PID 存入 */
                out[count++] = (__u32)pid;
            }
        }
    }
    closedir(proc);
    return count;
}

#endif // __BASIC_H__