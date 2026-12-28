#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define CUDA_SUCCESS 0
#define CUDA_ERROR_OUT_OF_MEMORY 2
#define MAXDEV 16
#define NSLOT 128
#define SHMAGIC 0x6f766770
#define MIB (1024ULL * 1024ULL)

struct shslot_mirror {
    int pid;
    int pad;
    uint64_t used[MAXDEV];
};

struct shreg_mirror {
    uint32_t magic;
    uint32_t nslot;
    uint64_t limit;
    struct shslot_mirror s[NSLOT];
};

typedef int (*bind_real_fn_t)(const char *, void *);
typedef int (*shared_mapped_fn_t)(void);
typedef int (*alloc_fn_t)(unsigned long long *, size_t);
typedef int (*free_fn_t)(unsigned long long);
typedef int (*pitch_fn_t)(unsigned long long *, size_t *, size_t, size_t, unsigned);
typedef int (*unmap_fn_t)(unsigned long long, size_t);
typedef int (*meminfo_fn_t)(size_t *, size_t *);

struct shim_api {
    void *handle;
    bind_real_fn_t bind_real;
    shared_mapped_fn_t shared_mapped;
    alloc_fn_t mem_alloc;
    free_fn_t mem_free;
    pitch_fn_t mem_alloc_pitch;
    unmap_fn_t mem_unmap;
    meminfo_fn_t mem_get_info;
};

struct kv {
    const char *key;
    const char *val;
};

typedef int (*sec_case_fn)(const struct shim_api *api, void *ctx);

static const char *g_so_path = "shim/build/libopenvgpu.so";
static int g_pass = 0;
static int g_fail = 0;

static unsigned long long g_fake_next_ptr = (1ULL << 32);
static size_t g_fake_alloc_calls = 0;
static size_t g_fake_forced_pitch = 0;

static int fake_cuCtxGetDevice(int *d) {
    if (d) *d = 0;
    return CUDA_SUCCESS;
}

static int fake_cuMemAlloc_v2(unsigned long long *p, size_t n) {
    (void)n;
    g_fake_alloc_calls++;
    if (p) *p = __atomic_fetch_add(&g_fake_next_ptr, 0x10000ULL, __ATOMIC_RELAXED);
    return CUDA_SUCCESS;
}

static int fake_cuMemFree_v2(unsigned long long p) {
    (void)p;
    return CUDA_SUCCESS;
}

static int fake_cuMemAllocPitch_v2(unsigned long long *p, size_t *pitch, size_t w, size_t h, unsigned elem) {
    (void)h;
    (void)elem;
    g_fake_alloc_calls++;
    if (p) *p = __atomic_fetch_add(&g_fake_next_ptr, 0x10000ULL, __ATOMIC_RELAXED);
    if (pitch) {
        if (g_fake_forced_pitch != 0) {
            *pitch = g_fake_forced_pitch;
        } else {
            *pitch = (w + 511U) & ~(size_t)511U;
        }
    }
    return CUDA_SUCCESS;
}

static int fake_cuMemUnmap(unsigned long long p, size_t n) {
    (void)p;
    (void)n;
    return CUDA_SUCCESS;
}

static int fake_cuMemGetInfo_v2(size_t *fre, size_t *tot) {
    if (fre) *fre = (size_t)(64ULL << 30);
    if (tot) *tot = (size_t)(80ULL << 30);
    return CUDA_SUCCESS;
}

static void clear_vgpu_env(void) {
    unsetenv("VGPU_MEM_LIMIT_MB");
    unsetenv("VGPU_MEM_LIMIT");
    unsetenv("CUDA_DEVICE_MEMORY_LIMIT");
    unsetenv("VGPU_RESERVE");
    unsetenv("VGPU_SHARED");
    unsetenv("VGPU_SHARED_GROUP");
    unsetenv("CUDA_DEVICE_MEMORY_SHARED_CACHE");
    unsetenv("VGPU_LOG");
    for (int d = 0; d <= MAXDEV; d++) {
        char k[40];
        snprintf(k, sizeof k, "CUDA_DEVICE_MEMORY_LIMIT_%d", d);
        unsetenv(k);
    }
}

static int load_sym(void *h, const char *name, void *out_fn_ptr, size_t ptr_sz) {
    dlerror();
    void *sym = dlsym(h, name);
    const char *err = dlerror();
    if (!sym || err) {
        fprintf(stderr, "  dlsym(%s) failed: %s\n", name, err ? err : "NULL");
        return -1;
    }
    memcpy(out_fn_ptr, &sym, ptr_sz);
    return 0;
}

static int init_shim_api(struct shim_api *api) {
    memset(api, 0, sizeof *api);
    api->handle = dlopen(g_so_path, RTLD_NOW | RTLD_LOCAL);
    if (!api->handle) {
        fprintf(stderr, "  dlopen(%s) failed: %s\n", g_so_path, dlerror());
        return -1;
    }
    if (load_sym(api->handle, "openvgpu_bind_real_for_test", &api->bind_real, sizeof api->bind_real) != 0 ||
        load_sym(api->handle, "openvgpu_shared_is_mapped", &api->shared_mapped, sizeof api->shared_mapped) != 0 ||
        load_sym(api->handle, "cuMemAlloc_v2", &api->mem_alloc, sizeof api->mem_alloc) != 0 ||
        load_sym(api->handle, "cuMemFree_v2", &api->mem_free, sizeof api->mem_free) != 0 ||
        load_sym(api->handle, "cuMemAllocPitch_v2", &api->mem_alloc_pitch, sizeof api->mem_alloc_pitch) != 0 ||
        load_sym(api->handle, "cuMemUnmap", &api->mem_unmap, sizeof api->mem_unmap) != 0 ||
        load_sym(api->handle, "cuMemGetInfo_v2", &api->mem_get_info, sizeof api->mem_get_info) != 0) {
        return -1;
    }

    void *p_ctx = NULL, *p_alloc = NULL, *p_free = NULL, *p_pitch = NULL, *p_unmap = NULL, *p_info = NULL;
    int (*f_ctx)(int *) = fake_cuCtxGetDevice;
    int (*f_alloc)(unsigned long long *, size_t) = fake_cuMemAlloc_v2;
    int (*f_free)(unsigned long long) = fake_cuMemFree_v2;
    int (*f_pitch)(unsigned long long *, size_t *, size_t, size_t, unsigned) = fake_cuMemAllocPitch_v2;
    int (*f_unmap)(unsigned long long, size_t) = fake_cuMemUnmap;
    int (*f_info)(size_t *, size_t *) = fake_cuMemGetInfo_v2;
    memcpy(&p_ctx, &f_ctx, sizeof p_ctx);
    memcpy(&p_alloc, &f_alloc, sizeof p_alloc);
    memcpy(&p_free, &f_free, sizeof p_free);
    memcpy(&p_pitch, &f_pitch, sizeof p_pitch);
    memcpy(&p_unmap, &f_unmap, sizeof p_unmap);
    memcpy(&p_info, &f_info, sizeof p_info);

    if (!api->bind_real("cuCtxGetDevice", p_ctx) ||
        !api->bind_real("cuMemAlloc_v2", p_alloc) ||
        !api->bind_real("cuMemFree_v2", p_free) ||
        !api->bind_real("cuMemAllocPitch_v2", p_pitch) ||
        !api->bind_real("cuMemUnmap", p_unmap) ||
        !api->bind_real("cuMemGetInfo_v2", p_info)) {
        fprintf(stderr, "  openvgpu_bind_real_for_test failed\n");
        return -1;
    }
    return 0;
}

static int run_forked(const char *name, mode_t child_umask, const struct kv *envs, sec_case_fn fn, void *ctx) {
    fflush(stdout);
    fflush(stderr);
    pid_t pid = fork();
    if (pid < 0) {
        fprintf(stderr, "FAIL [%s]: fork() failed: %s\n", name, strerror(errno));
        g_fail++;
        return 0;
    }
    if (pid == 0) {
        alarm(10);
        umask(child_umask);
        clear_vgpu_env();
        if (envs) {
            for (size_t i = 0; envs[i].key != NULL; i++) {
                if (setenv(envs[i].key, envs[i].val, 1) != 0) {
                    fprintf(stderr, "FAIL [%s]: setenv(%s) failed\n", name, envs[i].key);
                    fflush(stderr);
                    _exit(2);
                }
            }
        }
        struct shim_api api;
        if (init_shim_api(&api) != 0) {
            fflush(stderr);
            _exit(2);
        }
        int rc = fn(&api, ctx);
        fflush(stdout);
        fflush(stderr);
        _exit(rc == 0 ? 0 : 1);
    }

    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            fprintf(stderr, "FAIL [%s]: waitpid() failed: %s\n", name, strerror(errno));
            g_fail++;
            return 0;
        }
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "FAIL [%s]: child status=%d (exited=%d code=%d sig=%d)\n",
                name, status, WIFEXITED(status),
                WIFEXITED(status) ? WEXITSTATUS(status) : -1,
                WIFSIGNALED(status) ? WTERMSIG(status) : -1);
        g_fail++;
        return 0;
    }
    g_pass++;
    return 1;
}

/* 1. Symlink and hardlink hijack on VGPU_SHARED must be refused without touching target. */
static int case_shared_not_mapped(const struct shim_api *api, void *ctx) {
    (void)ctx;
    if (api->shared_mapped() != 0) {
        fprintf(stderr, "  expected VGPU_SHARED mapping to be refused\n");
        return 1;
    }
    /* Per-process cap must still hold fail-closed even when VGPU_SHARED was rejected. */
    unsigned long long ptr = 0;
    if (api->mem_alloc(&ptr, 32 * MIB) != CUDA_SUCCESS) {
        fprintf(stderr, "  expected 32 MiB alloc within 64 MiB cap to succeed\n");
        return 1;
    }
    if (api->mem_alloc(&ptr, 48 * MIB) != CUDA_ERROR_OUT_OF_MEMORY) {
        fprintf(stderr, "  expected 48 MiB alloc exceeding 64 MiB cap to fail OOM\n");
        return 1;
    }
    return 0;
}

/* 2 & 3. Newly created VGPU_SHARED file mode must match expected strict mode (0600 or 0660). */
struct mode_expect {
    const char *path;
    mode_t expected_mode;
};

static int case_shared_mode_check(const struct shim_api *api, void *ctx) {
    const struct mode_expect *me = (const struct mode_expect *)ctx;
    if (api->shared_mapped() != 1) {
        fprintf(stderr, "  expected VGPU_SHARED (%s) to map cleanly\n", me->path);
        return 1;
    }
    struct stat st;
    if (lstat(me->path, &st) != 0) {
        fprintf(stderr, "  lstat(%s) failed: %s\n", me->path, strerror(errno));
        return 1;
    }
    if (!S_ISREG(st.st_mode)) {
        fprintf(stderr, "  expected regular file at %s\n", me->path);
        return 1;
    }
    mode_t actual = st.st_mode & 0777;
    if (actual != me->expected_mode) {
        fprintf(stderr, "  mode mismatch on %s: got 0%03o expected 0%03o\n",
                me->path, (unsigned)actual, (unsigned)me->expected_mode);
        return 1;
    }
    if ((actual & 0007) != 0) {
        fprintf(stderr, "  world permission bits leaked on %s: 0%03o\n", me->path, (unsigned)actual);
        return 1;
    }
    return 0;
}

/* 5. Integer overflow & underflow attacks across cuMemAlloc_v2, cuMemAllocPitch_v2, cuMemUnmap, give_room. */
static int case_integer_overflow_defenses(const struct shim_api *api, void *ctx) {
    (void)ctx;
    /* Cap = 64 MiB, Reserve = 8 MiB -> 56 MiB usable. */
    unsigned long long legit = 0;
    if (api->mem_alloc(&legit, 16 * MIB) != CUDA_SUCCESS) {
        fprintf(stderr, "  initial 16 MiB alloc failed\n");
        return 1;
    }
    size_t calls_before = g_fake_alloc_calls;
    unsigned long long bogus = 0;

    /* Attack A: SIZE_MAX */
    if (api->mem_alloc(&bogus, SIZE_MAX) != CUDA_ERROR_OUT_OF_MEMORY) {
        fprintf(stderr, "  SIZE_MAX allocation did not fail with OOM\n");
        return 1;
    }
    /* Attack B: UINT64_MAX - 64 */
    if (api->mem_alloc(&bogus, (size_t)(UINT64_MAX - 64ULL)) != CUDA_ERROR_OUT_OF_MEMORY) {
        fprintf(stderr, "  UINT64_MAX-64 allocation did not fail with OOM\n");
        return 1;
    }
    /* Attack C: exact wraparound payload where (reserve + used + n) mod 2^64 == 4 MiB < 64 MiB */
    size_t wrap_n = (size_t)(UINT64_MAX - (24 * MIB) + (4 * MIB) + 1ULL);
    if (api->mem_alloc(&bogus, wrap_n) != CUDA_ERROR_OUT_OF_MEMORY) {
        fprintf(stderr, "  crafted wraparound allocation did not fail with OOM\n");
        return 1;
    }
    if (g_fake_alloc_calls != calls_before) {
        fprintf(stderr, "  overflowing cuMemAlloc_v2 reached underlying driver!\n");
        return 1;
    }

    /* Attack D: cuMemAllocPitch_v2 (w + 511) addition overflow */
    size_t pitch = 0;
    if (api->mem_alloc_pitch(&bogus, &pitch, SIZE_MAX - 16U, 4U, 4U) != CUDA_ERROR_OUT_OF_MEMORY) {
        fprintf(stderr, "  cuMemAllocPitch_v2 (w + 511) overflow did not fail with OOM\n");
        return 1;
    }
    /* Attack E: cuMemAllocPitch_v2 (aligned_w * h) multiplication overflow */
    if (api->mem_alloc_pitch(&bogus, &pitch, (size_t)(1ULL << 34), (size_t)(1ULL << 32), 4U) != CUDA_ERROR_OUT_OF_MEMORY) {
        fprintf(stderr, "  cuMemAllocPitch_v2 (aligned_w * h) overflow did not fail with OOM\n");
        return 1;
    }
    if (g_fake_alloc_calls != calls_before) {
        fprintf(stderr, "  overflowing cuMemAllocPitch_v2 guess reached underlying driver!\n");
        return 1;
    }

    /* Attack F: driver returns huge *pitch that overflows (*pitch * h) */
    g_fake_forced_pitch = (size_t)(1ULL << 40);
    if (api->mem_alloc_pitch(&bogus, &pitch, 512U, (size_t)(1ULL << 25), 4U) != CUDA_ERROR_OUT_OF_MEMORY) {
        /* Note: guess = 512 * 33554432 = 16 GiB > 64 MiB already OOMs, so also test small h with huge forced pitch */
        fprintf(stderr, "  cuMemAllocPitch_v2 large guess did not OOM\n");
        return 1;
    }
    g_fake_forced_pitch = (size_t)(1ULL << 54);
    if (api->mem_alloc_pitch(&bogus, &pitch, 512U, 4096U, 4U) != CUDA_ERROR_OUT_OF_MEMORY) {
        fprintf(stderr, "  cuMemAllocPitch_v2 (*pitch * h) overflow did not fail with OOM\n");
        return 1;
    }
    g_fake_forced_pitch = 0;

    /* Attack G: cuMemUnmap(p, n) where p + n wraps around 2^64 */
    if (api->mem_unmap(UINT64_MAX - 2047ULL, 8192U) != CUDA_SUCCESS) {
        fprintf(stderr, "  cuMemUnmap near UINT64_MAX failed unexpectedly\n");
        return 1;
    }

    /* Verify accounting remained exact (64 MiB total, 8 MiB reserve + 16 MiB used -> 40 MiB free). */
    size_t fre = 0, tot = 0;
    if (api->mem_get_info(&fre, &tot) != CUDA_SUCCESS) return 1;
    if (tot != 64 * MIB || fre != 40 * MIB) {
        fprintf(stderr, "  accounting corrupted after overflow attempts: tot=%zu fre=%zu\n", tot, fre);
        return 1;
    }

    /* Freeing legit allocation + extra unknown pointer free must never underflow used_b below 0. */
    if (api->mem_free(legit) != CUDA_SUCCESS) return 1;
    if (api->mem_free(0xdeadbeefULL) != CUDA_SUCCESS) return 1;
    if (api->mem_get_info(&fre, &tot) != CUDA_SUCCESS) return 1;
    if (tot != 64 * MIB || fre != 56 * MIB) {
        fprintf(stderr, "  accounting corrupted after free: tot=%zu fre=%zu\n", tot, fre);
        return 1;
    }
    return 0;
}

/* 6. Corrupted shared memory slot with UINT64_MAX saturates shared_sum instead of wrapping to 0. */
static int case_corrupted_shared_slot_saturation(const struct shim_api *api, void *ctx) {
    const char *shm_path = (const char *)ctx;
    if (api->shared_mapped() != 1) {
        fprintf(stderr, "  expected VGPU_SHARED to be mapped\n");
        return 1;
    }
    unsigned long long p0 = 0;
    if (api->mem_alloc(&p0, 4 * MIB) != CUDA_SUCCESS) {
        fprintf(stderr, "  initial 4 MiB shared alloc failed\n");
        return 1;
    }

    int fd = open(shm_path, O_RDWR);
    if (fd < 0) {
        fprintf(stderr, "  open(%s) failed: %s\n", shm_path, strerror(errno));
        return 1;
    }
    struct shreg_mirror *reg = mmap(NULL, sizeof *reg, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (reg == MAP_FAILED || reg->magic != SHMAGIC) {
        fprintf(stderr, "  mmap shared region failed or bad magic\n");
        return 1;
    }

    /* Poison two peer slots owned by alive parent PID: UINT64_MAX + 32 MiB would wrap to ~32 MiB without saturation! */
    int peer_pid = (int)getppid();
    int poisoned = 0;
    for (int i = 0; i < NSLOT && poisoned < 2; i++) {
        if (reg->s[i].pid == 0) {
            reg->s[i].pid = peer_pid;
            reg->s[i].used[0] = (poisoned == 0) ? UINT64_MAX : (32 * MIB);
            poisoned++;
        }
    }
    munmap(reg, sizeof *reg);
    if (poisoned < 2) {
        fprintf(stderr, "  could not poison peer slots\n");
        return 1;
    }

    /* Any new allocation must be denied because shared_sum saturates to UINT64_MAX > 128 MiB cap. */
    unsigned long long p1 = 0;
    if (api->mem_alloc(&p1, 1 * MIB) != CUDA_ERROR_OUT_OF_MEMORY) {
        fprintf(stderr, "  corrupted UINT64_MAX slot wrapped around and admitted allocation!\n");
        return 1;
    }
    size_t fre = 999, tot = 0;
    if (api->mem_get_info(&fre, &tot) != CUDA_SUCCESS) return 1;
    if (tot != 128 * MIB || fre != 0) {
        fprintf(stderr, "  expected tot=128 MiB and fre=0 under saturated shared_sum, got tot=%zu fre=%zu\n", tot, fre);
        return 1;
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc > 1 && argv[1][0] != '\0') {
        g_so_path = argv[1];
    }

    char tmp_tpl[] = "/tmp/openvgpu-sec-XXXXXX";
    char *tmpdir = mkdtemp(tmp_tpl);
    if (!tmpdir) {
        fprintf(stderr, "mkdtemp failed: %s\n", strerror(errno));
        return 2;
    }

    /* 1a. Symlink pointing to existing victim file */
    {
        char victim[PATH_MAX], sym[PATH_MAX];
        snprintf(victim, sizeof victim, "%s/victim.dat", tmpdir);
        snprintf(sym, sizeof sym, "%s/symlink_hijack.shm", tmpdir);
        int fd = open(victim, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd < 0 || write(fd, "DO_NOT_TOUCH", 12) != 12) {
            fprintf(stderr, "setup victim.dat failed\n");
            return 2;
        }
        close(fd);
        if (symlink(victim, sym) != 0) {
            fprintf(stderr, "symlink failed\n");
            return 2;
        }
        const struct kv envs[] = {
            {"VGPU_MEM_LIMIT_MB", "64"},
            {"VGPU_SHARED", sym},
            {NULL, NULL},
        };
        if (run_forked("shared_symlink_hijack_refused", 0022, envs, case_shared_not_mapped, NULL)) {
            struct stat st;
            char buf[32] = {0};
            int vfd = open(victim, O_RDONLY);
            ssize_t n = (vfd >= 0) ? read(vfd, buf, sizeof buf - 1) : -1;
            if (vfd >= 0) close(vfd);
            if (stat(victim, &st) != 0 || st.st_size != 12 || n != 12 || strcmp(buf, "DO_NOT_TOUCH") != 0) {
                fprintf(stderr, "FAIL [shared_symlink_victim_intact]: victim clobbered (size=%lld buf=%s)\n",
                        (long long)st.st_size, buf);
                g_fail++;
            } else {
                g_pass++;
            }
        }
        unlink(sym);

        /* 1b. Hardlink hijack (st_nlink > 1) */
        char hlink[PATH_MAX];
        snprintf(hlink, sizeof hlink, "%s/hardlink_hijack.shm", tmpdir);
        if (link(victim, hlink) == 0) {
            const struct kv henvs[] = {
                {"VGPU_MEM_LIMIT_MB", "64"},
                {"VGPU_SHARED", hlink},
                {NULL, NULL},
            };
            if (run_forked("shared_hardlink_hijack_refused", 0022, henvs, case_shared_not_mapped, NULL)) {
                struct stat st;
                if (stat(victim, &st) != 0 || st.st_size != 12) {
                    fprintf(stderr, "FAIL [shared_hardlink_victim_intact]: victim truncated\n");
                    g_fail++;
                } else {
                    g_pass++;
                }
            }
            unlink(hlink);
        }
        unlink(victim);

        /* 1c. Dangling symlink */
        char dangling_target[PATH_MAX], dangling_sym[PATH_MAX];
        snprintf(dangling_target, sizeof dangling_target, "%s/never_create_me.dat", tmpdir);
        snprintf(dangling_sym, sizeof dangling_sym, "%s/dangling.shm", tmpdir);
        if (symlink(dangling_target, dangling_sym) == 0) {
            const struct kv denvs[] = {
                {"VGPU_MEM_LIMIT_MB", "64"},
                {"VGPU_SHARED", dangling_sym},
                {NULL, NULL},
            };
            if (run_forked("shared_dangling_symlink_refused", 0000, denvs, case_shared_not_mapped, NULL)) {
                struct stat st;
                if (lstat(dangling_target, &st) == 0) {
                    fprintf(stderr, "FAIL [shared_dangling_target_uncreated]: dangling target was created\n");
                    g_fail++;
                    unlink(dangling_target);
                } else {
                    g_pass++;
                }
            }
            unlink(dangling_sym);
        }
    }

    /* 2. Strict 0600 permissions by default (even under permissive umask 0000) */
    {
        char shm600[PATH_MAX];
        snprintf(shm600, sizeof shm600, "%s/strict0600.shm", tmpdir);
        const struct kv envs[] = {
            {"VGPU_MEM_LIMIT_MB", "64"},
            {"VGPU_SHARED", shm600},
            {NULL, NULL},
        };
        struct mode_expect me = {shm600, 0600};
        run_forked("shared_default_mode_0600", 0000, envs, case_shared_mode_check, &me);
        unlink(shm600);
    }

    /* 3. VGPU_SHARED_GROUP=1 creates 0660 mode (even under restrictive umask 0022 AND permissive umask 0000) */
    {
        char shm660_a[PATH_MAX], shm660_b[PATH_MAX];
        snprintf(shm660_a, sizeof shm660_a, "%s/group0660_umask022.shm", tmpdir);
        snprintf(shm660_b, sizeof shm660_b, "%s/group0660_umask000.shm", tmpdir);
        const struct kv envs_a[] = {
            {"VGPU_MEM_LIMIT_MB", "64"},
            {"VGPU_SHARED", shm660_a},
            {"VGPU_SHARED_GROUP", "1"},
            {NULL, NULL},
        };
        struct mode_expect me_a = {shm660_a, 0660};
        run_forked("shared_group_mode_0660_umask022", 0022, envs_a, case_shared_mode_check, &me_a);
        unlink(shm660_a);

        const struct kv envs_b[] = {
            {"VGPU_MEM_LIMIT_MB", "64"},
            {"VGPU_SHARED", shm660_b},
            {"VGPU_SHARED_GROUP", "1"},
            {NULL, NULL},
        };
        struct mode_expect me_b = {shm660_b, 0660};
        run_forked("shared_group_mode_0660_umask000", 0000, envs_b, case_shared_mode_check, &me_b);
        unlink(shm660_b);
    }

    /* 4. Directory and FIFO targets refused without blocking or crashing */
    {
        char sub_dir[PATH_MAX], fifo_path[PATH_MAX];
        snprintf(sub_dir, sizeof sub_dir, "%s/not_a_file_dir", tmpdir);
        snprintf(fifo_path, sizeof fifo_path, "%s/not_a_file.fifo", tmpdir);
        if (mkdir(sub_dir, 0700) == 0) {
            const struct kv denvs[] = {
                {"VGPU_MEM_LIMIT_MB", "64"},
                {"VGPU_SHARED", sub_dir},
                {NULL, NULL},
            };
            run_forked("shared_directory_refused", 0022, denvs, case_shared_not_mapped, NULL);
            rmdir(sub_dir);
        }
        if (mkfifo(fifo_path, 0600) == 0) {
            const struct kv fenvs[] = {
                {"VGPU_MEM_LIMIT_MB", "64"},
                {"VGPU_SHARED", fifo_path},
                {NULL, NULL},
            };
            run_forked("shared_fifo_refused_nonblocking", 0022, fenvs, case_shared_not_mapped, NULL);
            unlink(fifo_path);
        }
    }

    /* 5. 64-bit integer overflow & wraparound attacks (single-process and VGPU_SHARED modes) */
    {
        const struct kv envs[] = {
            {"VGPU_MEM_LIMIT_MB", "64"},
            {"VGPU_RESERVE", "8m"},
            {NULL, NULL},
        };
        run_forked("integer_overflow_and_underflow_defenses", 0022, envs, case_integer_overflow_defenses, NULL);

        char ovf_shm[PATH_MAX];
        snprintf(ovf_shm, sizeof ovf_shm, "%s/overflow_shared.shm", tmpdir);
        const struct kv senvs[] = {
            {"VGPU_MEM_LIMIT_MB", "64"},
            {"VGPU_RESERVE", "8m"},
            {"VGPU_SHARED", ovf_shm},
            {NULL, NULL},
        };
        run_forked("integer_overflow_and_underflow_shared_mode", 0022, senvs, case_integer_overflow_defenses, NULL);
        unlink(ovf_shm);
    }

    /* 6. Corrupted shared memory slot with UINT64_MAX saturates cleanly */
    {
        char corrupt_shm[PATH_MAX];
        snprintf(corrupt_shm, sizeof corrupt_shm, "%s/corrupt_slot.shm", tmpdir);
        const struct kv envs[] = {
            {"VGPU_MEM_LIMIT_MB", "128"},
            {"VGPU_SHARED", corrupt_shm},
            {NULL, NULL},
        };
        run_forked("corrupted_shared_slot_uint64_max_saturation", 0022, envs,
                   case_corrupted_shared_slot_saturation, corrupt_shm);
        unlink(corrupt_shm);
    }

    rmdir(tmpdir);
    printf("test_security_hardening: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
