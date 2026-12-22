# judah-runtime-agent

Linux host agent that reports which packages are installed, loaded and
running, what listens, and where processes connect. The report format,
privacy rules and how Judah uses the evidence are in
[`docs/RUNTIME_AGENT.md`](../docs/RUNTIME_AGENT.md).

```sh
go build -o judah-runtime-agent ./cmd/judah-runtime-agent   # no C toolchain needed
go test ./...                                               # eBPF tests skip unless root with kernel BTF
sudo go test ./internal/ebpf ./internal/agent -run 'Collector|ShortLived' -v
sudo ./judah-runtime-agent --once --dry-run                 # print one /proc snapshot report
```

The BPF program is `internal/ebpf/bpf/agent.c`. Its compiled objects and Go
bindings (`agent_{x86,arm64}_bpfel.{go,o}`) are committed; after editing the
C source, regenerate them with `go generate ./internal/ebpf` (needs clang and
the libbpf headers, `apt-get install clang libbpf-dev`).

Executable mappings are traced with the first hook the kernel allows:
`fentry` on `security_mmap_file` with `bpf_d_path` (full path from the
kernel), the same hook without `bpf_d_path`, or the `mmap` system call on the
`sys_enter` raw tracepoint. The last two report a file name, device and inode
that the agent resolves through `/proc/<pid>/maps`, or through an earlier
mapping of the same file; loads it cannot resolve are logged, never guessed.
