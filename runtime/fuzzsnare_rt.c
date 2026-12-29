// FuzzSnare runtime library (linked into the protected binary).
//
// State lives in an anonymous MAP_SHARED mapping created by the constructor.
// Under AFL-style fork servers every execution is a fork of the fork-server
// process, so children inherit the mapping and their writes are visible to all
// later executions of the same fuzzing session: this is the physical carrier of
// the "most recent 300 execution records". A normal stand-alone invocation
// creates its own mapping, records one execution and exits with stats = 0.
//
// Configuration: environment FB_CONFIG=<file> (KEY=VALUE lines) or the compile-time
// default path FB_DEFAULT_CONFIG. Keys: TAU1..TAU6, DIR1..DIR6 (high|low), ALPHA_US, T1, T2, T1C, T2C,
// MIN_N. Missing file or key -> built-in default. FB_DUMP=<file> logs records and
// update steps (calibration only); FB_NOINTERFERE=1 disables all interference
// (calibration only).

#define _GNU_SOURCE
#include <errno.h>
#include <math.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <time.h>
#include <unistd.h>

#define FB_WINDOW 300
#define FB_UPDATE 20
#define FB_MAX_TU 8192
#define FB_LOG_MAX 256

#ifndef FB_DEFAULT_CONFIG
#define FB_DEFAULT_CONFIG "./config/thresholds.txt"
#endif

/* Weak: the llvm_mode_crash runtime of SLIME has no coverage map; coverage pollution
 * is then simply skipped for that mode. */
extern unsigned char* __afl_area_ptr __attribute__((weak));
extern unsigned int afl_map_size __attribute__((weak));

struct fb_tu {
  int32_t* cnt;
  const float* score;
  uint32_t n;
};

struct fb_state {
  uint64_t seed;
  uint64_t n;        /* records written to the window */
  uint64_t t;        /* consecutive suspected update steps */
  uint64_t keyhits;  /* key-block hits of the session */
  uint64_t crash_cnt;
  uint64_t fake_crashes;
  uint64_t hidden_crashes;
  uint32_t stats;
  uint32_t stage;    /* 0 none, 1 coverage, 2 +delay, 3 +crash */
  float hy[FB_WINDOW];
  float hs[FB_WINDOW];
};

static struct fb_state* S;
static struct fb_tu g_tu[FB_MAX_TU];
static uint32_t g_ntu;
static uint64_t g_total;
static float* g_p;
static int g_ablation;
static int g_nointerfere;
static FILE* g_dump;
static char g_log[FB_LOG_MAX];

/* configuration (defaults replaced by the config file) */
static double CFG_TAU[6] = {1e9, 1e9, 1e9, 1e9, 1e9, 1e9};
static int CFG_DIR[6] = {1, 1, 1, 1, 1, 1}; /* +1 high (F > tau), -1 low (F < tau) */
static double CFG_ALPHA_US = 100.0;
static uint64_t CFG_T1 = 3, CFG_T2 = 10, CFG_T1C = 1000, CFG_T2C = 5000;
static uint64_t CFG_MIN_N = FB_UPDATE;
/* Arming: the gate is not evaluated before the session has executed ARM_N inputs. A
 * fuzzer first replays and calibrates its seeds (valid inputs, like normal batch use);
 * no legitimate use runs tens of thousands of inputs through one fork-server session. */
static uint64_t CFG_ARM = 20000;
static double CFG_DMAX_US = 20000;  /* per-execution bound of the structured delay */
static double g_delay_spent;        /* process-private: delay already applied in this execution */

static uint64_t rnd(void) {
  uint64_t x = S->seed;
  x ^= x >> 12;
  x ^= x << 25;
  x ^= x >> 27;
  S->seed = x;
  return x * 2685821657736338717ULL;
}

static double now_us(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return ts.tv_sec * 1e6 + ts.tv_nsec / 1e3;
}

static void busy_delay_us(double us) {
  double end = now_us() + us;
  while (now_us() < end) {
  }
}

static void log_line(const char* fmt, ...) {
  if (!g_dump) return;
  va_list ap;
  va_start(ap, fmt);
  vfprintf(g_dump, fmt, ap);
  va_end(ap);
  fputc('\n', g_dump);
  fflush(g_dump);
}

static const char* fb_getenv(const char* key);

static void load_config(void) {
  const char* path = fb_getenv("FB_CONFIG");
  if (!path || !*path) path = FB_DEFAULT_CONFIG;
  FILE* f = fopen(path, "r");
  if (!f) return;
  char line[256];
  while (fgets(line, sizeof line, f)) {
    char key[64], word[16];
    double value;
    if (sscanf(line, " DIR%1[1-6] = %15[a-z]", key, word) == 2)
      CFG_DIR[key[0] - '1'] = strcmp(word, "low") ? 1 : -1; /* low: votes when the feature falls below tau */
    if (sscanf(line, " %63[A-Z_0-9] = %lf", key, &value) != 2) continue;
    if (!strncmp(key, "TAU", 3) && strlen(key) == 4 && key[3] >= '1' && key[3] <= '6')
      CFG_TAU[key[3] - '1'] = value;
    else if (!strcmp(key, "ALPHA_US")) CFG_ALPHA_US = value;
    else if (!strcmp(key, "T1")) CFG_T1 = (uint64_t)value;
    else if (!strcmp(key, "T2")) CFG_T2 = (uint64_t)value;
    else if (!strcmp(key, "T1C")) CFG_T1C = (uint64_t)value;
    else if (!strcmp(key, "T2C")) CFG_T2C = (uint64_t)value;
    else if (!strcmp(key, "MIN_N")) CFG_MIN_N = (uint64_t)value;
    else if (!strcmp(key, "ARM_N")) CFG_ARM = (uint64_t)value;
    else if (!strcmp(key, "DMAX_US")) CFG_DMAX_US = value;
  }
  fclose(f);
}

/* ------------------------------------------------------------------ gate */

static void fb_update_stage(void) {
  uint64_t m = S->n < FB_WINDOW ? S->n : FB_WINDOW;
  if (m < CFG_MIN_N || S->n < CFG_ARM) return;
  double F[6] = {0}; /* variance accumulates into F[0]/F[3]: must start from zero */
  for (int half = 0; half < 2; half++) {
    const float* h = half ? S->hs : S->hy;
    double mean = 0, slope_num = 0, slope_den = 0, mn = 1e30, mx = -1e30;
    for (uint64_t i = 0; i < m; i++) mean += h[i];
    mean /= (double)m;
    for (uint64_t i = 0; i < m; i++) {
      double d = h[i] - mean;
      F[half * 3] += d * d;                     /* variance */
      slope_num += ((double)i - (m - 1) / 2.0) * (h[i] - mean);
      slope_den += ((double)i - (m - 1) / 2.0) * ((double)i - (m - 1) / 2.0);
      if (h[i] < mn) mn = h[i];
      if (h[i] > mx) mx = h[i];
    }
    F[half * 3] = sqrt(F[half * 3] / (double)m); /* SD */
    F[half * 3 + 1] = slope_den > 0 ? slope_num / slope_den : 0.0; /* Slope */
    F[half * 3 + 2] = mx - mn;                  /* Range */
  }
  int A = 0;
  for (int j = 0; j < 6; j++) A += (CFG_DIR[j] * F[j] > CFG_DIR[j] * CFG_TAU[j]);
  S->stats = (g_ablation == 2) ? 1 : (A >= 4);
  if (!S->stats) {
    S->t = 0;
    S->stage = 0;
  } else {
    S->t++;
    if (g_ablation == 3) S->stage = 3;
    else if (S->t < CFG_T1) S->stage = 1;
    else if (S->t < CFG_T2) S->stage = 2;
    else S->stage = 3;
  }
  if (g_ablation == 4 || g_nointerfere) S->stage = 0;
  log_line("U %llu %.6g %.6g %.6g %.6g %.6g %.6g %d %u %u", (unsigned long long)S->n,
           F[0], F[1], F[2], F[3], F[4], F[5], A, S->stats, S->stage);
}

static void fb_record(void) {
  if (!S) return;
  double cy = 0, cc = 0, pmean = 0, pvar = 0, pmax = 0;
  uint64_t N = 0;
  for (uint32_t u = 0; u < g_ntu; u++) {
    const int32_t* cnt = g_tu[u].cnt;
    const float* score = g_tu[u].score;
    for (uint32_t i = 0; i < g_tu[u].n; i++) {
      if (cnt[i] <= 0) continue;
      double c = cnt[i];
      cy += c * score[i];
      cc += c;
      double p = c; /* divided by max(c) afterwards */
      g_p[N++] = (float)p;
      if (p > pmax) pmax = p;
    }
  }
  double Y = cc > 0 ? cy / cc : 0, Std = 0;
  if (N > 0 && pmax > 0) {
    for (uint64_t i = 0; i < N; i++) g_p[i] /= (float)pmax;
    for (uint64_t i = 0; i < N; i++) pmean += g_p[i];
    pmean /= (double)N;
    for (uint64_t i = 0; i < N; i++) pvar += (g_p[i] - pmean) * (g_p[i] - pmean);
    Std = sqrt(pvar / (double)N);
  }
  uint64_t slot = S->n % FB_WINDOW;
  S->hy[slot] = (float)Y;
  S->hs[slot] = (float)Std;
  S->n++;
  log_line("R %llu %.6g %.6g", (unsigned long long)S->n, Y, Std);
  if (S->n % FB_UPDATE == 0) fb_update_stage();
}

/* ------------------------------------------------------------ interference */

static int being_traced(void) {
  int traced = 0;
  FILE* f = fopen("/proc/self/status", "r");
  if (f) {
    char line[256];
    while (fgets(line, sizeof line, f))
      if (!strncmp(line, "TracerPid:", 10)) {
        traced = atoi(line + 10) != 0;
        break;
      }
    fclose(f);
  }
  return traced;
}

static void real_signal(int sig) {
  signal(sig, SIG_DFL);
  raise(sig);
  _exit(128 + sig); /* unreachable */
}

static void on_signal(int sig) {
  if (!S || !S->stats || S->stage < 3 || g_ablation == 4 || g_nointerfere) {
    real_signal(sig);
    return;
  }
  S->crash_cnt++;
  if (S->crash_cnt % 100 == 0) { /* limited reproducibility window: keep 1 of 100 */
    real_signal(sig);
  }
  S->hidden_crashes++;
  if (being_traced()) {
    switch (rnd() % 3) {
      case 0: real_signal(SIGBUS); break;                      /* fake crash */
      case 1: busy_delay_us(200000.0 + (rnd() % 1800001)); _exit(0); break; /* 200 ms .. 2 s */
      default: real_signal(SIGTERM); break;
    }
  }
  switch (rnd() % 4) {
    case 1: busy_delay_us(50000.0 + (rnd() % 450001)); _exit(0); break; /* 50 .. 500 ms */
    case 2: _exit(128 + (int)(rnd() % 32)); break;              /* exit code in [128, 159] */
    default: _exit(0); break;                                    /* normal-looking exit */
  }
}

void __fb_key(int32_t i) {
  if (!S || !S->stats || S->stage == 0) return;
  uint64_t hits = ++S->keyhits;
  if (S->stage >= 1 && &__afl_area_ptr && __afl_area_ptr) { /* coverage feedback pollution */
    unsigned size = &afl_map_size && afl_map_size ? afl_map_size : 65536;
    unsigned mask = size - 1;
    for (int k = 0; k < 4; k++) __afl_area_ptr[(unsigned)rnd() & mask]++;
  }
  if (S->stage >= 2 && CFG_ALPHA_US > 0) { /* structured delay: alpha * Score(v_i) */
    /* i is a per-TU index: find the owning translation unit */
    double sc = 1.0;
    uint32_t off = (uint32_t)i;
    for (uint32_t u = 0; u < g_ntu; u++) {
      if (off < g_tu[u].n) { sc = g_tu[u].score[off]; break; }
      off -= g_tu[u].n;
    }
    double want = CFG_ALPHA_US * sc;
    /* The delay of one execution is bounded so that deep inputs are slowed down
     * instead of being turned into timeouts by the delay alone. */
    if (CFG_DMAX_US > 0 && g_delay_spent + want > CFG_DMAX_US)
      want = CFG_DMAX_US > g_delay_spent ? CFG_DMAX_US - g_delay_spent : 0;
    if (want > 0) {
      busy_delay_us(want);
      g_delay_spent += want;
    }
  }  if (S->stage >= 3 && hits % CFG_T1C == 0 && hits >= CFG_T2C && (rnd() & 1)) {
    if (rnd() % 100 < 80) { /* fake crash */
      S->fake_crashes++;
      signal(SIGBUS, SIG_DFL);
      raise(SIGBUS);
      _exit(135);
    }
    log_line("L fake-crash skipped %llu", (unsigned long long)hits);
  }
}

/* ------------------------------------------------------------------ init */

/* The AFL runtime starts the fork server from a priority-0 constructor, i.e. before
 * ordinary constructors run. The shared state must therefore exist before that
 * point, so it is created from .preinit_array (executed before all constructors of
 * the main executable): the fork server owns the mapping and every execution
 * inherits it. Constructors then only register their translation units. */
/* In .preinit_array the libc environ pointer is not set up yet, so read the
 * environment of the process directly. Returns a pointer into a static buffer
 * (valid until the next call) or NULL. */
static const char* fb_getenv(const char* key) {
  static char buf[65536];
  int fd = open("/proc/self/environ", O_RDONLY);
  if (fd < 0) return NULL;
  ssize_t len = read(fd, buf, sizeof buf - 1);
  close(fd);
  if (len <= 0) return NULL;
  buf[len] = 0;
  size_t klen = strlen(key);
  for (ssize_t i = 0; i < len;) {
    ssize_t j = i;
    while (j < len && buf[j]) j++;
    if ((size_t)(j - i) > klen && !strncmp(buf + i, key, klen) && buf[i + klen] == '=')
      return buf + i + klen + 1;
    i = j + 1;
  }
  return NULL;
}

static void fb_preinit(void) {
  if (S) return;
  S = mmap(NULL, sizeof *S, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  if (S == MAP_FAILED) {
    S = NULL;
    return;
  }
  memset(S, 0, sizeof *S);
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  S->seed = ts.tv_nsec ^ (getpid() << 16) ^ 0x9E3779B97F4A7C15ULL;
  if (!S->seed) S->seed = 88172645463325252ULL;
  const char* ni = fb_getenv("FB_NOINTERFERE");
  g_nointerfere = ni && !strcmp(ni, "1");
  load_config();
  const char* dump = fb_getenv("FB_DUMP");
  if (dump && *dump) g_dump = fopen(dump, "a");
  atexit(fb_record);
  signal(SIGSEGV, on_signal);
  signal(SIGABRT, on_signal);
  signal(SIGFPE, on_signal);
  signal(SIGBUS, on_signal);
  signal(SIGTRAP, on_signal);
}
__attribute__((section(".preinit_array"), used)) static void (*const fb_preinit_entry)(void) = fb_preinit;

void __fb_init(int32_t* cnt, const float* score, int32_t n, int32_t ablation) {
  if (g_ntu >= FB_MAX_TU) return;
  g_ablation = ablation;
  g_tu[g_ntu].cnt = cnt;
  g_tu[g_ntu].score = score;
  g_tu[g_ntu].n = (uint32_t)n;
  g_ntu++;
  g_total += (uint64_t)n;
  g_p = malloc(sizeof(float) * (g_total ? g_total : 1));
}
