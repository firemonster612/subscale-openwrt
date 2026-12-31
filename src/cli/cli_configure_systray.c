/* Install the per-user systemd or freedesktop startup files.
 * Ported from Tailscale v1.104.7, client/systray/startup-creator.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/fmt.h"
#include "base/fs.h"
#include "base/go_errno.h"
#include "base/lit.h"
#include "base/loop_child.h"
#include "base/path.h"
#include "base/proc.h"
#include "cli/cli_commands.h"
#include "cli/cli_frame.h"
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/limits.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h> // IWYU pragma: keep
#include <unistd.h>

#include "systray_icons.inc"

enum {
    TOOL_OUTPUT = 1024
};

static const char *find_tool(const char *name, char path[PATH_MAX])
{
    const char *search = getenv("PATH");
    while (search && *search) {
        size_t n = strcspn(search, ":");
        struct stat st;
        if (fmt(path, PATH_MAX, "%.*s%s%s", (int)n, search, n ? "/" : "", name) < PATH_MAX &&
            !stat(path, &st) && !S_ISDIR(st.st_mode) && !access(path, X_OK))
            return *path == '/' ? NULL
                                : "cannot run executable found relative to current directory";
        search += n + (search[n] == ':');
    }
    return "executable file not found in $PATH";
}

static int own_cli(char path[PATH_MAX])
{
    const char *invoked = (const char *)getauxval(AT_EXECFN);
    if (!invoked || !*invoked)
        return -1;
    if (*invoked == '/')
        return fmt_copy(path, PATH_MAX, invoked) < PATH_MAX ? 0 : -1;
    if (!getcwd(path, PATH_MAX))
        return -1;
    size_t n = strlen(path);
    return fmt(path + n, PATH_MAX - n, "/%s", invoked) < PATH_MAX - n ? 0 : -1;
}

static int write_file(const char *path, const void *data, size_t n, mode_t mode)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0)
        return -1;
    if (!write_all(fd, data, n))
        return close(fd);
    int error = errno;
    close(fd);
    errno = error;
    return -1;
}

static int startup_error(const char *action, const char *op, const char *path, int error)
{
    fd_printf_stdout("%s: %s %s: %s\n\n", action, op, path, go_errno_text(error));
    return -1;
}

static int startup_dir(char path[PATH_MAX], const char *subdir, const char *error_message)
{
    const char *config = getenv("XDG_CONFIG_HOME"), *home = getenv("HOME");
    if ((!config || !*config) && (!home || !*home)) {
        fd_printf_stdout(
            "unable to locate user home: neither $XDG_CONFIG_HOME nor $HOME are defined\n\n");
        return -1;
    }
    int xdg = config && *config;
    if (fmt(path, PATH_MAX, "%s%s/%s", xdg ? config : home, xdg ? "" : "/.config", subdir) >=
        PATH_MAX)
        return startup_error(error_message, "mkdir", path, ENAMETOOLONG);
    path_clean(path);
    size_t failed;
    if (fs_mkdir_all(path, 0755, &failed)) {
        path[failed] = 0;
        return startup_error(error_message, "mkdir", path, errno);
    }
    return 0;
}

static int install_systemd(void)
{
    char bin[PATH_MAX], path[PATH_MAX], body[PATH_MAX + 256];
    const char *error = find_tool("tailscale", bin);
    if (error) {
        fd_printf_stdout("failed to find tailscale binary exec: \"tailscale\": %s\n\n", error);
        return -1;
    }
    struct stat target, self;
    int same_binary = !stat(bin, &target) && !stat("/proc/self/exe", &self) &&
        target.st_dev == self.st_dev && target.st_ino == self.st_ino;
    if (!same_binary && own_cli(bin))
        return startup_error("failed to find tailscale binary", "readlink", "/proc/self/exe",
                             errno);
    if (startup_dir(path, "systemd/user", "failed creating systemd user dir"))
        return -1;
    size_t n = strlen(path);
    if (fmt(path + n, PATH_MAX - n, "/tailscale-systray.service") >= PATH_MAX - n)
        return startup_error("failed writing systemd user service", "open", path, ENAMETOOLONG);
    n = fmt(body, sizeof body,
            "[Unit]\nDescription=Tailscale System Tray\n"
            "Documentation=https://tailscale.com/kb/1597/linux-systray\n"
            "Requires=dbus.service\nAfter=dbus.service\nPartOf=default.target\n\n"
            "[Service]\nType=simple\nExecStart=%s systray\n\n"
            "[Install]\nWantedBy=default.target\n",
            bin);
    if (write_file(path, body, n, 0755))
        return startup_error("failed writing systemd user service", "open", path, errno);
    fd_printf_stdout("Successfully installed systemd service to: ");
    write_all(1, path, strlen(path));
    fd_printf_stdout("\nTo enable and start the service, run:\n"
                     "  systemctl --user daemon-reload\n"
                     "  systemctl --user enable --now tailscale-systray\n");
    return 0;
}

static int run_tool(const char *const args[], char error[TOOL_OUTPUT], char out[TOOL_OUTPUT])
{
    char path[PATH_MAX];
    out[0] = 0;
    const char *lookup = find_tool(args[0], path);
    if (lookup) {
        fmt(error, TOOL_OUTPUT, "exec: \"%s\": %s", args[0], lookup);
        return -1;
    }
    int pipefd[2];
    if (pipe2(pipefd, O_CLOEXEC)) {
        fmt_copy(error, TOOL_OUTPUT, go_errno_text(errno));
        return -1;
    }
    pid_t pid;
    int err = proc_spawn(path, args, pipefd[1], -1, &pid);
    close(pipefd[1]);
    if (err) {
        close(pipefd[0]);
        fmt(error, TOOL_OUTPUT, "fork/exec %s: %s", path, go_errno_text(err));
        return -1;
    }
    size_t used = 0;
    char buf[256];
    for (;;) {
        ssize_t n = read(pipefd[0], buf, sizeof buf);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break;
        size_t room = TOOL_OUTPUT - 1 - used;
        size_t copy = (size_t)n < room ? (size_t)n : room;
        memcpy(out + used, buf, copy);
        used += copy;
    }
    out[used] = 0;
    close(pipefd[0]);
    int status = loop_child_reap(pid);
    if (status == 0)
        return 0;
    if (status < 0)
        fmt_copy(error, TOOL_OUTPUT, go_errno_text(-status));
    else if (WIFEXITED(status))
        fmt(error, TOOL_OUTPUT, "exit status %d", WEXITSTATUS(status));
    else
        fmt(error, TOOL_OUTPUT, "signal: %s", strsignal(WTERMSIG(status)));
    return -1;
}

static const char *install_icons(const char *dir)
{
    char svg[PATH_MAX], png[PATH_MAX];
    fmt(svg, sizeof svg, "%s/tailscale.svg", dir);
    fmt(png, sizeof png, "%s/tailscale.png", dir);
    if (write_file(svg, systray_svg, sizeof systray_svg, 0644) ||
        write_file(png, systray_png, sizeof systray_png, 0644)) {
        fd_printf_stdout("unable to install icon, continuing without: %s\n", go_errno_text(errno));
        return "network-transmit";
    }
    const char *svg_args[] = {"xdg-icon-resource", "install", "--size",    "scalable",
                              "--novendor",        svg,       "tailscale", NULL};
    const char *png_args[] = {"xdg-icon-resource", "install", "--size",    "512",
                              "--novendor",        png,       "tailscale", NULL};
    char svg_err[TOOL_OUTPUT], svg_out[TOOL_OUTPUT], png_err[TOOL_OUTPUT], png_out[TOOL_OUTPUT];
    int svg_rc = run_tool(svg_args, svg_err, svg_out);
    if (!run_tool(png_args, png_err, png_out) || !svg_rc)
        return "tailscale";
    fd_printf_stdout("unable to install icon, continuing without: unable to install svg: %s - %s\n",
                     svg_err, svg_out);
    fd_printf_stdout("unable to install png: %s - %s\n", png_err, png_out);
    return "network-transmit";
}

static int edit_desktop(const char *file, const char *icon)
{
    char bin[PATH_MAX];
    if (own_cli(bin))
        return startup_error("failed to find tailscale binary", "readlink", "/proc/self/exe",
                             errno);
    char command[2 * PATH_MAX + 24] = "--set-value=";
    size_t len = strlen(command);
    int quote = strpbrk(bin, " \t\n\"'\\><~|&;$*?#()`") != NULL;
    if (quote)
        command[len++] = '"';
    for (const char *s = bin; *s; s++) {
        if (strchr("\"`$\\", *s))
            command[len++] = '\\';
        command[len++] = *s;
    }
    if (quote)
        command[len++] = '"';
    memcpy(command + len, LIT(" systray") + 1);
    const char *exec_args[] = {"desktop-file-edit", "--set-key=Exec", command, file, NULL};
    const char *try_args[] = {"desktop-file-edit", "--set-key=TryExec", command, file, NULL};
    char icon_arg[32];
    fmt(icon_arg, sizeof icon_arg, "--set-icon=%s", icon);
    const char *icon_args[] = {"desktop-file-edit", icon_arg, file, NULL};
    const char *const *edits[] = {exec_args, try_args, icon_args};
    int failed = 0;
    for (size_t i = 0; i < sizeof edits / sizeof edits[0]; i++) {
        if (i == 1)
            command[len] = 0;
        char error[TOOL_OUTPUT], out[TOOL_OUTPUT];
        if (!run_tool(edits[i], error, out))
            continue;
        if (!failed)
            fd_printf_stdout("failed changing autostart file, try rebooting: ");
        failed = 1;
        fd_printf_stdout("cmd:");
        for (const char *const *arg = edits[i]; *arg; arg++) {
            write_all(1, LIT(" "));
            write_all(1, *arg, strlen(*arg));
        }
        fd_printf_stdout(": %s\n%s\n", error, out);
    }
    if (failed)
        fd_printf_stdout("\n");
    return failed ? -1 : 0;
}

static int install_desktop(const char *tmp, const char *icon)
{
    static const char entry[] =
        "[Desktop Entry]\nType=Application\nVersion=1.0\nName=Tailscale System Tray\n"
        "Comment=Tailscale system tray applet for managing Tailscale\n"
        "Exec=/usr/bin/tailscale systray\nTryExec=/usr/bin/tailscale\nTerminal=false\n"
        "NoDisplay=true\nStartupNotify=false\nIcon=tailscale\nCategories=Network;System;\n"
        "X-GNOME-Autostart-enabled=true\n";
    char dir[PATH_MAX], path[PATH_MAX];
    if (write_file(tmp, entry, sizeof entry - 1, 0755))
        return startup_error("unable to create desktop file", "open", tmp, errno);
    if (startup_dir(dir, "autostart", "failed creating freedesktop autostart dir"))
        return -1;
    if (fmt(path, sizeof path, "%s/tailscale-systray.desktop", dir) >= sizeof path)
        return startup_error("unable to install desktop file", "open", path, ENAMETOOLONG);
    const char *args[] = {"desktop-file-install", "--dir", dir, tmp, NULL};
    char error[TOOL_OUTPUT], out[TOOL_OUTPUT];
    if (run_tool(args, error, out)) {
        fd_printf_stdout("unable to install desktop file: %s - %s\n\n", error, out);
        return -1;
    }
    if (edit_desktop(path, icon))
        return -1;
    fd_printf_stdout("Successfully installed freedesktop autostart service to: ");
    write_all(1, path, strlen(path));
    fd_printf_stdout("\nThe service will run upon logging in.\n");
    return 0;
}

static int install_freedesktop(void)
{
    char dir[PATH_MAX], path[PATH_MAX];
    const char *base = getenv("TMPDIR");
    if (!base || !*base)
        base = "/tmp";
    if (fmt(dir, sizeof dir, "%s/tailscale-systrayXXXXXX", base) >=
        sizeof dir - sizeof "/tailscale-systray.desktop")
        return startup_error("unable to make tmpDir", "mkdir", dir, ENAMETOOLONG);
    if (!mkdtemp(dir))
        return startup_error("unable to make tmpDir", "mkdir", dir, errno);
    const char *icon = install_icons(dir);
    fmt(path, sizeof path, "%s/tailscale-systray.desktop", dir);
    int rc = install_desktop(path, icon);
    unlink(path);
    fmt(path, sizeof path, "%s/tailscale.png", dir);
    unlink(path);
    fmt(path, sizeof path, "%s/tailscale.svg", dir);
    unlink(path);
    rmdir(dir);
    return rc;
}

int cli_configure_systray(int argc, char **argv)
{
    const char *system = cli_flag_str("enable-startup", "");
    if (!strcmp(system, "systemd"))
        return install_systemd() ? cli_usage(argc, argv) : 0;
    if (!strcmp(system, "freedesktop"))
        return install_freedesktop() ? cli_usage(argc, argv) : 0;
    if (*system)
        fd_printf_stdout("unsupported init system '%s'\n\n", system);
    return cli_usage(argc, argv);
}
