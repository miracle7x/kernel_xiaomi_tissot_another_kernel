#!/bin/bash
# BakaSU + SUSFS inline hook untuk kernel 4.9 (non-GKI).
# Jalankan dari root source kernel.
#
# Pakai:  bash bakasu.sh [defconfig]
#   defconfig  default: vince_defconfig  (atau env DEFCONFIG=...)
#   env SUSFS_PATCH  default: patches/susfs-vince-4.9.patch
#
# Urutan: clone BakaSU -> apply patch SUSFS -> config -> pasang hook ksu_handle_*
set -e

DEFCONFIG_NAME="${1:-${DEFCONFIG:-tissot_defconfig}}"
D="arch/arm64/configs/$DEFCONFIG_NAME"
SUSFS_PATCH="${SUSFS_PATCH:-patches/susfs-vince-4.9.patch}"

# ---------- 1. BakaSU ----------
[ -d KernelSU ] || git clone https://github.com/Baka-SU/BakaSU KernelSU
[ -e drivers/kernelsu ] || ln -s ../KernelSU/kernel drivers/kernelsu
grep -q 'kernelsu/' drivers/Makefile || echo 'obj-$(CONFIG_KSU) += kernelsu/' >> drivers/Makefile
grep -q 'drivers/kernelsu/Kconfig' drivers/Kconfig || \
  sed -i '/^endmenu/i source "drivers/kernelsu/Kconfig"' drivers/Kconfig

# ---------- 2. Patch SUSFS ----------
if [ -f fs/susfs.c ]; then
  echo "SUSFS sudah ada di source, skip apply patch"
elif [ -f "$SUSFS_PATCH" ]; then
  git apply --check "$SUSFS_PATCH"
  git apply "$SUSFS_PATCH"
  echo "Patch SUSFS diterapkan: $SUSFS_PATCH"
else
  echo "ERROR: fs/susfs.c belum ada dan patch tidak ditemukan: $SUSFS_PATCH" >&2
  exit 1
fi

# ---------- 3. Config ----------
[ -f "$D.txt" ] && mv "$D.txt" "$D"
[ -f "$D" ] || { echo "ERROR: $D tidak ada" >&2; exit 1; }
sed -i '/CONFIG_KSU\|CONFIG_KPM/d' "$D"
# Mode inline: JANGAN set CONFIG_KSU_MANUAL_HOOK
printf 'CONFIG_KSU=y\nCONFIG_KSU_SUSFS=y\n' >> "$D"
sed -i 's/depends on DEBUG_KERNEL && KALLSYMS$/depends on KALLSYMS/' init/Kconfig

# ---------- 4. Hook inline ksu_handle_* ----------
python3 - <<'PY'
import glob, re

KSU = "KernelSU/kernel"

# nama: (prototipe cadangan, jumlah parameter)
FALLBACK = {
    "ksu_handle_execveat": ("int ksu_handle_execveat(int *fd, struct filename **filename_ptr, void *argv, void *envp, int *flags)", 5),
    "ksu_handle_faccessat": ("int ksu_handle_faccessat(int *dfd, const char __user **filename_user, int *mode, int *flags)", 4),
    "ksu_handle_stat": ("int ksu_handle_stat(int *dfd, const char __user **filename_user, int *flags)", 3),
    "ksu_handle_vfs_fstat": ("void ksu_handle_vfs_fstat(int fd, loff_t *kstat_size_ptr)", 2),
    "ksu_handle_sys_read": ("int ksu_handle_sys_read(unsigned int fd, char __user **buf_ptr, size_t *count_ptr)", 3),
    "ksu_handle_setresuid": ("int ksu_handle_setresuid(uid_t ruid, uid_t euid, uid_t suid)", 3),
    "ksu_handle_input_handle_event": ("int ksu_handle_input_handle_event(unsigned int *type, unsigned int *code, int *value)", 3),
    "ksu_handle_sys_reboot": ("int ksu_handle_sys_reboot(int magic1, int magic2, unsigned int cmd, void __user **arg)", 4),
}

def nparams(args):
    a = args.strip()
    return 0 if a in ("", "void") else a.count(",") + 1

def get_proto(name):
    """Ambil prototipe dari source BakaSU; kalau tidak ketemu pakai cadangan."""
    fb, want = FALLBACK[name]
    pat = re.compile(r'^(?!static)([ \t\w\*]*?)\b' + name + r'\s*\(([^)]*)\)\s*[{;]', re.M)
    for p in glob.glob(KSU + "/**/*.[ch]", recursive=True):
        try:
            s = open(p, errors="ignore").read()
        except OSError:
            continue
        m = pat.search(s)
        if not m:
            continue
        rtype = re.sub(r'\b(extern|inline|__maybe_unused)\b', '', m.group(1))
        rtype = " ".join(rtype.split())
        args = " ".join(m.group(2).split())
        if not rtype:
            continue
        if nparams(args) != want:
            raise SystemExit(
                f"GAGAL: prototipe {name} di BakaSU ({p}) punya {nparams(args)} parameter, "
                f"script mengharapkan {want}:\n  {rtype} {name}({args})\n"
                f"Sesuaikan pemanggilan hook di script ini.")
        print(f"proto {name}: dari {p}")
        return f"extern {rtype} {name}({args});"
    print(f"WARN: {name} tidak ditemukan di {KSU}, pakai prototipe cadangan")
    return "extern " + fb + ";"

def g(code):
    return "#ifdef CONFIG_KSU\n" + code + "#endif\n"

def func_span(s, sig_re, label):
    m = re.search(sig_re, s, re.M)
    if not m:
        raise SystemExit(f"GAGAL {label}: fungsi tidak ketemu: {sig_re}")
    end = s.index("\n}\n", m.end()) + 3
    return m, end

def apply_hook(path, name, sig_re, anchor_re, call, after=False, extern_sig=None):
    s = open(path).read()
    if re.search(r'\b' + name + r'\(', s):
        print(f"SKIP {path}: {name} sudah ada")
        return
    label = f"{path}/{name}"
    # 1) panggilan di dalam fungsi
    m, end = func_span(s, sig_re, label)
    body = s[m.end():end]
    a = re.search(anchor_re, body, re.M)
    if not a:
        raise SystemExit(f"GAGAL {label}: anchor tidak ketemu: {anchor_re}")
    pos = a.end() if after else a.start()
    body = body[:pos] + g(call) + body[pos:]
    s = s[:m.end()] + body + s[end:]
    # 2) deklarasi extern sebelum fungsi
    em = re.search(extern_sig or sig_re, s, re.M)
    if not em:
        raise SystemExit(f"GAGAL {label}: posisi extern tidak ketemu")
    decl = g(get_proto(name) + "\n") + "\n"
    s = s[:em.start()] + decl + s[em.start():]
    open(path, "w").write(s)
    print(f"OK   {path}: {name}")

VFS_FSTAT_SIG = r'^int vfs_fstat\([^{]*\{\n'

apply_hook("fs/exec.c", "ksu_handle_execveat",
           r'^static int do_execveat_common\([^{]*\{\n',
           r'^\tif \(IS_ERR\(filename\)\)',
           "\tksu_handle_execveat(&fd, &filename, &argv, &envp, &flags);\n")

apply_hook("fs/open.c", "ksu_handle_faccessat",
           r'^SYSCALL_DEFINE3\(faccessat,[^{]*\{\n',
           r'^\tif \(mode & ~S_IRWXO\)',
           "\tksu_handle_faccessat(&dfd, &filename, &mode, NULL);\n\n")

apply_hook("fs/read_write.c", "ksu_handle_sys_read",
           r'^SYSCALL_DEFINE3\(read,[^{]*\{\n',
           r'^\tif \(f\.file\) \{',
           "\tksu_handle_sys_read(fd, &buf, &count);\n\n")

apply_hook("fs/stat.c", "ksu_handle_vfs_fstat",
           VFS_FSTAT_SIG,
           r'^\t\terror = vfs_getattr\(&f\.file->f_path, stat\);\n',
           "\t\tif (!error)\n\t\t\tksu_handle_vfs_fstat(fd, &stat->size);\n",
           after=True)

apply_hook("fs/stat.c", "ksu_handle_stat",
           r'^int vfs_fstatat\([^{]*\{\n',
           r'^\tif \(\(flag & ~\(AT_SYMLINK_NOFOLLOW',
           "\tksu_handle_stat(&dfd, &filename, &flag);\n\n",
           extern_sig=VFS_FSTAT_SIG)

# kernel/reboot.c tidak ada di 4.9: syscall reboot ada di kernel/sys.c
apply_hook("kernel/sys.c", "ksu_handle_sys_reboot",
           r'^SYSCALL_DEFINE4\(reboot,[^{]*\{\n',
           r'^\t/\* We only trust the superuser with rebooting the system\. \*/',
           "\tksu_handle_sys_reboot(magic1, magic2, cmd, &arg);\n\n")

apply_hook("kernel/sys.c", "ksu_handle_setresuid",
           r'^SYSCALL_DEFINE3\(setresuid,[^{]*\{\n',
           r'^\tkruid = make_kuid\(ns, ruid\);',
           "\tksu_handle_setresuid(ruid, euid, suid);\n\n")

apply_hook("drivers/input/input.c", "ksu_handle_input_handle_event",
           r'^static void input_handle_event\([^{]*\{\n',
           r'^\tint disposition = input_get_disposition\(dev, type, code, &value\);\n',
           "\tksu_handle_input_handle_event(&type, &code, &value);\n",
           after=True)
PY

# ---------- 5. inline_hook_check.mk: reboot.c -> sys.c ----------
for f in $(find KernelSU/kernel -name 'inline_hook_check.mk' 2>/dev/null); do
  sed -i 's#\$(srctree)/kernel/reboot\.c#$(srctree)/kernel/sys.c#g' "$f"
  echo "check dialihkan reboot.c -> sys.c: $f"
done

# ---------- 6. Verifikasi (meniru inline_hook_check.mk) ----------
fail=0
chk() { grep -q "$1" "$2" || { echo "HILANG: $1 di $2"; fail=1; }; }
chk ksu_handle_setresuid            kernel/sys.c
chk ksu_handle_sys_reboot           kernel/sys.c
chk ksu_handle_execveat             fs/exec.c
chk ksu_handle_faccessat            fs/open.c
chk ksu_handle_sys_read             fs/read_write.c
chk ksu_handle_stat                 fs/stat.c
chk ksu_handle_vfs_fstat            fs/stat.c
chk ksu_handle_input_handle_event   drivers/input/input.c
for old in ksu_vfs_read_hook ksu_input_hook ksu_execveat_hook ksu_init_rc_hook; do
  grep -rwq "$old" fs/read_write.c fs/stat.c fs/exec.c drivers/input/input.c && \
    { echo "HOOK LAMA TERDETEKSI: $old"; fail=1; }
done
grep -rwq CONFIG_KSU_MANUAL_HOOK fs/exec.c fs/open.c fs/read_write.c fs/stat.c kernel/sys.c drivers/input/input.c && \
  echo "WARN: guard CONFIG_KSU_MANUAL_HOOK masih ada di source"
[ "$fail" = 0 ] || exit 1
echo "BakaSU + SUSFS inline hook terpasang ($DEFCONFIG_NAME)"
