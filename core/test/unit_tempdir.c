// unit_tempdir.c - a test's scratch directories have one owner, tp_tempdir (lib_proc.h), and are gone when the
// process that made them exits, a run whose checks failed included.
//
// Each case forks a child that plays a whole test run: it makes directories with tp_tempdir, fills them (files, a
// subdirectory, a link to a directory outside), tells the parent their paths over a pipe, and ends as a test ends:
// main's return of T_DONE() after a failed check, or after passing ones. The parent then looks: the directories are
// gone, and what the link named is not. A forked process that only exits (a server's helper, a child a test
// starts) must leave its parent's directories alone, and a crash, which runs no exit handlers, is the one way a
// directory stays.
#include "t.h"
#include "lib_proc.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define N_DIRS 2

static bool gone(const char *p) {
    struct stat st;
    return lstat(p, &st) != 0 && errno == ENOENT;
}

static void write_file(const char *dir, const char *name) {
    char p[PATH_MAX];
    snprintf(p, sizeof p, "%s/%s", dir, name);
    FILE *f = fopen(p, "w");
    if (f) {
        fputs("scratch\n", f);
        fclose(f);
    }
}

// The child's run: N_DIRS directories, filled, their paths written to fd; then the end a test run has.
enum ending { FAILED_CHECK, PASSED, CRASH };
static int child_run(int fd, const char *outside, enum ending how) {
    for (int i = 0; i < N_DIRS; i++) {
        char d[PATH_MAX], sub[PATH_MAX + 8], link[PATH_MAX + 8];
        if (tp_tempdir(d, sizeof d) != 0) return 3;
        write_file(d, "db.sqlite");
        snprintf(sub, sizeof sub, "%s/sub", d);
        mkdir(sub, 0700);
        write_file(sub, "nested");
        snprintf(link, sizeof link, "%s/out", d);
        if (symlink(outside, link) != 0) return 3;   // removing the link must never empty what it names
        if (write(fd, d, sizeof d) != (ssize_t)sizeof d) return 3;
    }
    close(fd);
    if (how == CRASH) raise(SIGKILL);
    // A test run's end: its checks, then main's `return T_DONE();`, which is exit(T_DONE()).
    T_CHECK(how == PASSED);
    exit(T_DONE());
}

// Runs a child to its end; its directories into dirs, its wait status into *status.
static void run_child(const char *outside, enum ending how, char dirs[N_DIRS][PATH_MAX], int *status) {
    int p[2];
    T_EQ_INT(pipe(p), 0);
    fflush(NULL);
    pid_t pid = fork();
    T_CHECK(pid >= 0);
    if (pid == 0) {
        close(p[0]);
        int devnull = open("/dev/null", O_WRONLY);   // the planted failure's FAIL line is not this test's
        dup2(devnull, 1);
        dup2(devnull, 2);
        child_run(p[1], outside, how);
        _exit(3);
    }
    close(p[1]);
    for (int i = 0; i < N_DIRS; i++) T_EQ_INT(read(p[0], dirs[i], PATH_MAX), PATH_MAX);
    close(p[0]);
    T_EQ_INT(waitpid(pid, status, 0), pid);
}

// What the links name: a directory of the parent's, with a file in it.
static void outside_dir(char *out, size_t cap) {
    T_EQ_INT(tp_tempdir(out, cap), 0);
    write_file(out, "keep");
}

static bool kept(const char *outside) {
    char p[PATH_MAX];
    snprintf(p, sizeof p, "%s/keep", outside);
    return !gone(p);
}

static void a_run_with_a_failed_check_leaves_no_directory(void) {
    char outside[PATH_MAX], dirs[N_DIRS][PATH_MAX];
    outside_dir(outside, sizeof outside);
    int st = 0;
    run_child(outside, FAILED_CHECK, dirs, &st);
    T_CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 1);   // the run did fail
    for (int i = 0; i < N_DIRS; i++) T_CHECK(gone(dirs[i]));
    T_CHECK(kept(outside));
}

static void a_passing_run_leaves_no_directory(void) {
    char outside[PATH_MAX], dirs[N_DIRS][PATH_MAX];
    outside_dir(outside, sizeof outside);
    int st = 0;
    run_child(outside, PASSED, dirs, &st);
    T_CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    for (int i = 0; i < N_DIRS; i++) T_CHECK(gone(dirs[i]));
    T_CHECK(kept(outside));
}

// A crash runs no exit handlers: the directories stay, beside the crash. This pins the one case down (and removes
// what it left, as the crash's reader would).
static void a_crash_leaves_its_directories(void) {
    char outside[PATH_MAX], dirs[N_DIRS][PATH_MAX];
    outside_dir(outside, sizeof outside);
    int st = 0;
    run_child(outside, CRASH, dirs, &st);
    T_CHECK(WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL);
    for (int i = 0; i < N_DIRS; i++) {
        T_CHECK(!gone(dirs[i]));
        tp_rm_tree(dirs[i]);
        T_CHECK(gone(dirs[i]));
    }
    T_CHECK(kept(outside));
}

// A forked process inherits the exit handler; its exit must not take the directories of the process that made them.
static void a_forked_childs_exit_leaves_its_parents_directories(void) {
    char d[PATH_MAX];
    T_EQ_INT(tp_tempdir(d, sizeof d), 0);
    write_file(d, "db.sqlite");
    fflush(NULL);
    pid_t pid = fork();
    T_CHECK(pid >= 0);
    if (pid == 0) exit(0);
    int st = 0;
    T_EQ_INT(waitpid(pid, &st, 0), pid);
    T_CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    T_CHECK(!gone(d));
    char p[PATH_MAX + 16];
    snprintf(p, sizeof p, "%s/db.sqlite", d);
    T_CHECK(!gone(p));
}

// tp_rm_tree handed a link as its root removes the link, never what it names (nftw with FTW_PHYS still descends a
// symlinked root on macOS).
static void a_root_that_is_a_link_is_removed_as_a_link(void) {
    char outside[PATH_MAX], d[PATH_MAX], link[PATH_MAX + 16];
    outside_dir(outside, sizeof outside);
    T_EQ_INT(tp_tempdir(d, sizeof d), 0);
    snprintf(link, sizeof link, "%s/root-link", d);
    T_EQ_INT(symlink(outside, link), 0);
    tp_rm_tree(link);
    T_CHECK(gone(link));
    T_CHECK(kept(outside));
    T_CHECK(!gone(outside));
}

static void removing_a_missing_tree_is_quiet(void) {
    char d[PATH_MAX];
    T_EQ_INT(tp_tempdir(d, sizeof d), 0);
    tp_rm_tree(d);
    T_CHECK(gone(d));
    tp_rm_tree(d);   // again, and at exit: no error, no crash
    T_CHECK(gone(d));
}

int main(int argc, char **argv) {
    // tools/run_one_test.sh's crash: two directories, their paths on stdout, then abort() as a sanitizer's failure
    // ends a test. No exit handler runs; the runner's per-run directory is what must go.
    if (argc == 2 && strcmp(argv[1], "--abort") == 0) {
        char d[PATH_MAX];
        for (int i = 0; i < 2; i++)
            if (tp_tempdir(d, sizeof d) == 0) {
                write_file(d, "db.sqlite");
                printf("%s\n", d);
            }
        fflush(stdout);
        abort();
    }
    T_RUN(a_run_with_a_failed_check_leaves_no_directory);
    T_RUN(a_passing_run_leaves_no_directory);
    T_RUN(a_crash_leaves_its_directories);
    T_RUN(a_forked_childs_exit_leaves_its_parents_directories);
    T_RUN(a_root_that_is_a_link_is_removed_as_a_link);
    T_RUN(removing_a_missing_tree_is_quiet);
    return T_DONE();
}
