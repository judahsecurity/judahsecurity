package ebpf

// Regenerate after editing bpf/agent.c (needs clang and libbpf headers):
//
//	go generate ./internal/ebpf
//
// The generated .go and .o files are committed so a plain `go build` needs no
// C toolchain.
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -Werror -I/usr/include/x86_64-linux-gnu -I/usr/include/aarch64-linux-gnu" -target amd64,arm64 -type event agent bpf/agent.c
