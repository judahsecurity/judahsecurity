// SPDX-License-Identifier: GPL-2.0
// Judah runtime agent: exec, executable mmap, outbound connect and listen
// events. Only metadata leaves the kernel: pids, paths of executables and
// mapped files, socket addresses. No arguments, environment or payloads.
//
// Kernel types are declared minimally and relocated with CO-RE
// (preserve_access_index), so no vmlinux.h is needed to build.

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>

char LICENSE[] SEC("license") = "GPL";

#define PATH_LEN 256
#define PROT_EXEC 0x4
#define TCP_SYN_SENT 2
#define TCP_LISTEN 10

enum event_type { EV_EXEC = 1, EV_MMAP = 2, EV_CONNECT = 3, EV_LISTEN = 4 };

struct qstr { const unsigned char *name; } __attribute__((preserve_access_index));
struct dentry { struct qstr d_name; } __attribute__((preserve_access_index));
struct super_block { __u32 s_dev; } __attribute__((preserve_access_index));
struct inode { unsigned long i_ino; struct super_block *i_sb; } __attribute__((preserve_access_index));
struct vfsmount;
struct path { struct vfsmount *mnt; struct dentry *dentry; } __attribute__((preserve_access_index));
struct file { struct path f_path; struct inode *f_inode; } __attribute__((preserve_access_index));
struct linux_binprm { const char *filename; } __attribute__((preserve_access_index));
struct fdtable { unsigned int max_fds; struct file **fd; } __attribute__((preserve_access_index));
struct files_struct { struct fdtable *fdt; } __attribute__((preserve_access_index));
struct task_struct { int pid; int tgid; struct files_struct *files; } __attribute__((preserve_access_index));
struct in6_addr { __u8 u6_addr8[16]; } __attribute__((preserve_access_index));
struct sock_common {
	__u32 skc_daddr;
	__u32 skc_rcv_saddr;
	__u16 skc_dport;
	__u16 skc_num;
	unsigned short skc_family;
	struct in6_addr skc_v6_daddr;
	struct in6_addr skc_v6_rcv_saddr;
} __attribute__((preserve_access_index));
struct sock { struct sock_common __sk_common; } __attribute__((preserve_access_index));

struct event {
	__u32 type;
	__u32 pid;
	__u64 ino;
	__u32 dev;
	__u16 family;
	__u16 port;
	__u8 addr[16];
	__u8 path_is_full;
	__u8 _pad[7];
	char path[PATH_LEN];
};

// Force the type into BTF so bpf2go generates a Go struct for it.
const struct event *unused_event __attribute__((unused));

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 22);
} events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} lost SEC(".maps");

static __always_inline struct event *reserve(__u32 type)
{
	struct event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
	if (!ev) {
		__u32 zero = 0;
		__u64 *n = bpf_map_lookup_elem(&lost, &zero);
		if (n)
			__sync_fetch_and_add(n, 1);
		return 0;
	}
	__builtin_memset(ev, 0, sizeof(*ev));
	ev->type = type;
	ev->pid = bpf_get_current_pid_tgid() >> 32;
	return ev;
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(on_exec, struct task_struct *p, int old_pid, struct linux_binprm *bprm)
{
	struct event *ev = reserve(EV_EXEC);
	if (!ev)
		return 0;
	ev->pid = BPF_CORE_READ(p, tgid);
	bpf_probe_read_kernel_str(ev->path, sizeof(ev->path), BPF_CORE_READ(bprm, filename));
	bpf_ringbuf_submit(ev, 0);
	return 0;
}

static __always_inline int mmap_event(struct file *file, unsigned long prot, int full_path)
{
	if (!file || !(prot & PROT_EXEC))
		return 0;
	struct event *ev = reserve(EV_MMAP);
	if (!ev)
		return 0;
	ev->ino = BPF_CORE_READ(file, f_inode, i_ino);
	ev->dev = BPF_CORE_READ(file, f_inode, i_sb, s_dev);
	if (full_path) {
		if (bpf_d_path(&file->f_path, ev->path, sizeof(ev->path)) > 0)
			ev->path_is_full = 1;
	}
	if (!ev->path_is_full)
		bpf_probe_read_kernel_str(ev->path, sizeof(ev->path),
					  BPF_CORE_READ(file, f_path.dentry, d_name.name));
	bpf_ringbuf_submit(ev, 0);
	return 0;
}

// Preferred: the kernel resolves the full path. Rejected by the verifier on
// kernels whose bpf_d_path allowlist does not include this hook.
SEC("fentry/security_mmap_file")
int BPF_PROG(on_mmap_dpath, struct file *file, unsigned long prot, unsigned long flags)
{
	return mmap_event(file, prot, 1);
}

// Fallback: file name, inode and device; user space resolves the path from
// /proc/<pid>/maps.
SEC("fentry/security_mmap_file")
int BPF_PROG(on_mmap, struct file *file, unsigned long prot, unsigned long flags)
{
	return mmap_event(file, prot, 0);
}

// Fallback for kernels without BPF trampolines (fentry) or kprobes: the
// mmap system call itself, on the raw sys_enter tracepoint. The file comes
// from the calling task's fd table, so the data matches on_mmap. Arguments
// are read from the saved user registers by index: x86-64 pt_regs holds dx
// (3rd arg) at 12 and r8 (5th) at 9; arm64 holds x2 and x4 at 2 and 4.
#if defined(__TARGET_ARCH_x86)
#define NR_MMAP 9
#define PROT_IDX 12
#define FD_IDX 9
#elif defined(__TARGET_ARCH_arm64)
#define NR_MMAP 222
#define PROT_IDX 2
#define FD_IDX 4
#else
#error "unsupported architecture"
#endif

SEC("tp_btf/sys_enter")
int BPF_PROG(on_mmap_syscall, void *regs, long id)
{
	if (id != NR_MMAP)
		return 0;
	unsigned long r[16];
	if (bpf_probe_read_kernel(r, sizeof(r), regs))
		return 0;
	unsigned long prot = r[PROT_IDX];
	long fd = (long)r[FD_IDX];
	if (!(prot & PROT_EXEC) || fd < 0)
		return 0;
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct fdtable *fdt = BPF_CORE_READ(task, files, fdt);
	if (!fdt || (unsigned long)fd >= BPF_CORE_READ(fdt, max_fds))
		return 0;
	struct file **fds = BPF_CORE_READ(fdt, fd);
	struct file *file = 0;
	if (bpf_probe_read_kernel(&file, sizeof(file), &fds[fd]) || !file)
		return 0;
	return mmap_event(file, prot, 0);
}

SEC("tp_btf/inet_sock_set_state")
int BPF_PROG(on_sock_state, const struct sock *sk, int oldstate, int newstate)
{
	if (newstate != TCP_SYN_SENT && newstate != TCP_LISTEN)
		return 0;
	unsigned short family = BPF_CORE_READ(sk, __sk_common.skc_family);
	if (family != 2 && family != 10)
		return 0;
	struct event *ev = reserve(newstate == TCP_SYN_SENT ? EV_CONNECT : EV_LISTEN);
	if (!ev)
		return 0;
	ev->family = family;
	if (newstate == TCP_SYN_SENT) {
		ev->port = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
		if (family == 2) {
			__u32 a = BPF_CORE_READ(sk, __sk_common.skc_daddr);
			__builtin_memcpy(ev->addr, &a, 4);
		} else {
			BPF_CORE_READ_INTO(&ev->addr, sk, __sk_common.skc_v6_daddr);
		}
	} else {
		ev->port = BPF_CORE_READ(sk, __sk_common.skc_num);
		if (family == 2) {
			__u32 a = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
			__builtin_memcpy(ev->addr, &a, 4);
		} else {
			BPF_CORE_READ_INTO(&ev->addr, sk, __sk_common.skc_v6_rcv_saddr);
		}
	}
	bpf_ringbuf_submit(ev, 0);
	return 0;
}
