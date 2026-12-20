#!/bin/bash
# Pasang BakaSU (manual hook) ke kernel 4.9. Jalankan dari root source kernel.
set -e

[ -d KernelSU ] || git clone https://github.com/Baka-SU/BakaSU KernelSU
[ -e drivers/kernelsu ] || ln -s ../KernelSU/kernel drivers/kernelsu
grep -q 'kernelsu/' drivers/Makefile || echo 'obj-$(CONFIG_KSU) += kernelsu/' >> drivers/Makefile
grep -q 'drivers/kernelsu/Kconfig' drivers/Kconfig || \
  sed -i '/^endmenu/i source "drivers/kernelsu/Kconfig"' drivers/Kconfig

D=arch/arm64/configs/tissot_defconfig
[ -f "$D.txt" ] && mv "$D.txt" "$D"
sed -i '/CONFIG_KSU\|CONFIG_KPM/d' "$D"
printf 'CONFIG_KSU=y\nCONFIG_KSU_MANUAL_HOOK=y\n' >> "$D"
sed -i 's/depends on DEBUG_KERNEL && KALLSYMS$/depends on KALLSYMS/' init/Kconfig

python3 - <<'PY'
import re

def guard(code):
    return "#ifdef CONFIG_KSU_MANUAL_HOOK\n" + code + "#endif\n"

def patch(path, anchor, new, count=1, optional=False):
    s = open(path).read()
    n = s.count(anchor)
    if n != count:
        if optional and n == 0:
            print(f"SKIP {path}: {anchor[:50]!r}")
            return
        raise SystemExit(f"GAGAL patch {path}: ketemu {n}, harusnya {count}: {anchor!r}")
    open(path, "w").write(s.replace(anchor, new))

# ---------- fs/exec.c ----------
f = "fs/exec.c"
s = open(f).read()
if "ksu_handle_execveat" not in s:
    m = (re.search(r'^static int do_execveat_common\([^{]*\{\n', s, re.M)
         or re.search(r'^static int __do_execve_file\([^{]*\{\n', s, re.M))
    if not m:
        raise SystemExit("GAGAL patch fs/exec.c: fungsi execve tidak ditemukan")
    end = s.index("\n}\n", m.end()) + 3
    body = s[m.end():end]

    # hook sebelum cek IS_ERR(filename)
    if body.count("\tif (IS_ERR(filename))") < 1:
        raise SystemExit("GAGAL patch fs/exec.c: 'if (IS_ERR(filename))' tidak ada")
    body = body.replace(
        "\tif (IS_ERR(filename))",
        guard("\tksu_handle_execveat(&fd, &filename, &argv, &envp, &flags);\n")
        + "\tif (IS_ERR(filename))", 1)

    # hook post sebelum setiap putname(filename)
    post = guard("\tksu_handle_post_execveat(&fd, &filename, &argv, &envp, &flags, &retval);\n")
    body, n = re.subn(r'(?:\tif \(filename\)\n)?\tputname\(filename\);\n',
                      lambda mm: post + mm.group(0), body)
    if n < 1:
        raise SystemExit("GAGAL patch fs/exec.c: putname(filename) tidak ketemu")

    decl = guard(
        "extern int ksu_handle_execveat(int *fd, struct filename **filename_ptr,\n"
        "\t\tvoid *argv, void *envp, int *flags);\n"
        "extern int ksu_handle_post_execveat(int *fd, struct filename **filename_ptr,\n"
        "\t\tvoid *argv, void *envp, int *flags, int *retval);\n") + "\n"
    s = s[:m.start()] + decl + s[m.start():m.end()] + body + s[end:]
    open(f, "w").write(s)

# ---------- fs/open.c (faccessat) ----------
f = "fs/open.c"
s = open(f).read()
if "ksu_handle_faccessat" not in s:
    m = re.search(r'^SYSCALL_DEFINE3\(faccessat,[^{]*\{\n', s, re.M)
    if not m:
        raise SystemExit("GAGAL patch fs/open.c: SYSCALL_DEFINE3(faccessat) tidak ketemu")
    i = s.index("\tif (mode & ~S_IRWXO)", m.end())
    decl = guard("extern int ksu_handle_faccessat(int *dfd, const char __user **filename_user,\n"
                 "\t\tint *mode, int *flags);\n") + "\n"
    hook = guard("\tksu_handle_faccessat(&dfd, &filename, &mode, NULL);\n\n")
    s = s[:m.start()] + decl + s[m.start():i] + hook + s[i:]
    open(f, "w").write(s)

# ---------- fs/stat.c ----------
f = "fs/stat.c"
if "ksu_handle_stat" not in open(f).read():
    decl = guard(
        "extern int ksu_handle_stat(int *dfd, const char __user **filename_user, int *flags);\n"
        "extern void ksu_handle_newfstat_ret(unsigned int *fd, struct stat __user **statbuf_ptr);\n"
        "#if defined(__ARCH_WANT_STAT64) || defined(__ARCH_WANT_COMPAT_STAT64)\n"
        "extern void ksu_handle_fstat64_ret(unsigned long *fd, struct stat64 __user **statbuf_ptr);\n"
        "#endif\n") + "\n"
    a = "#if !defined(__ARCH_WANT_STAT64) || defined(__ARCH_WANT_SYS_NEWFSTATAT)\nSYSCALL_DEFINE4(newfstatat,"
    patch(f, a, decl + a)

    hook = guard("\tksu_handle_stat(&dfd, &filename, &flag);\n")
    for name, st, opt in (("newfstatat", "stat", False), ("fstatat64", "stat64", True)):
        a = (f"SYSCALL_DEFINE4({name}, int, dfd, const char __user *, filename,\n"
             f"\t\tstruct {st} __user *, statbuf, int, flag)\n{{\n"
             "\tstruct kstat stat;\n\tint error;\n\n")
        patch(f, a, a + hook, optional=opt)

    for name, st, cp, fdt, opt in (
            ("newfstat", "stat", "cp_new_stat", "unsigned int", False),
            ("fstat64", "stat64", "cp_new_stat64", "unsigned long", True)):
        a = (f"SYSCALL_DEFINE2({name}, {fdt}, fd, struct {st} __user *, statbuf)\n{{\n"
             "\tstruct kstat stat;\n\tint error = vfs_fstat(fd, &stat);\n\n"
             f"\tif (!error)\n\t\terror = {cp}(&stat, statbuf);\n\n")
        patch(f, a, a + guard(f"\tksu_handle_{name}_ret(&fd, &statbuf);\n"), optional=opt)

# ---------- kernel/reboot.c ----------
f = "kernel/reboot.c"
if "ksu_handle_sys_reboot" not in open(f).read():
    a = "SYSCALL_DEFINE4(reboot, int, magic1, int, magic2, unsigned int, cmd,\n"
    patch(f, a, guard("extern int ksu_handle_sys_reboot(int magic1, int magic2, unsigned int cmd,\n"
                      "\t\tvoid __user **arg);\n") + "\n" + a)
    a = "\t/* We only trust the superuser with rebooting the system. */\n"
    patch(f, a, guard("\tksu_handle_sys_reboot(magic1, magic2, cmd, &arg);\n") + a)

print("Hook BakaSU terpasang")
PY

# ---------- SUSFS inline hook (JackA1ltman susfs_patch_to_4.9.patch) ----------
SUSFS_PATCH_URL="https://raw.githubusercontent.com/JackA1ltman/NonGKI_Kernel_Build_2nd/mainline/Patches/Patch/susfs_patch_to_4.9.patch"

if [ ! -f fs/susfs.c ]; then
  curl -fsSL "$SUSFS_PATCH_URL" -o /tmp/susfs_patch_to_4.9.patch
  # cek dulu; kalau ada hunk gagal, tampilkan dan hentikan
  git apply --check /tmp/susfs_patch_to_4.9.patch 2>/tmp/susfs_check.log || {
    echo "SUSFS patch gagal cocok:"; cat /tmp/susfs_check.log
    git apply --reject --whitespace=nowarn /tmp/susfs_patch_to_4.9.patch || true
    find . -name '*.rej' -print -exec cat {} \;
    exit 1
  }
  git apply --whitespace=nowarn /tmp/susfs_patch_to_4.9.patch
fi

sed -i '/CONFIG_KSU_SUSFS/d' "$D"
cat >> "$D" <<'EOF'
CONFIG_KSU_SUSFS=y
CONFIG_KSU_SUSFS_SUS_PATH=y
CONFIG_KSU_SUSFS_SUS_MOUNT=y
CONFIG_KSU_SUSFS_SUS_KSTAT=y
CONFIG_KSU_SUSFS_SPOOF_UNAME=y
CONFIG_KSU_SUSFS_OPEN_REDIRECT=y
CONFIG_KSU_SUSFS_ENABLE_LOG=y
EOF
