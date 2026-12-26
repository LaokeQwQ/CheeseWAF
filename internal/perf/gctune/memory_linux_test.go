//go:build linux

package gctune

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLinuxMemoryBudgetHierarchy(t *testing.T) {
	const nested = "4:cpu:/other\n0::/team/job/worker\n"
	for _, tc := range []struct {
		name, membership string
		files            map[string]string
		want             uint64
		source           string
	}{
		{
			name: "grandparent binds despite unlimited leaf and missing parent", membership: nested,
			files: map[string]string{"memory.max": "max", "team/memory.max": "1073741824", "team/job/worker/memory.max": "max"},
			want:  1 << 30, source: "cgroup-v2-nested",
		},
		{
			name: "leaf tighter than finite root and parent", membership: nested,
			files: map[string]string{"memory.max": "4294967296", "team/job/memory.max": "2147483648", "team/job/worker/memory.max": "536870912"},
			want:  512 << 20, source: "cgroup-v2-nested",
		},
		{
			name: "parent tighter than root and leaf", membership: nested,
			files: map[string]string{"memory.max": "4294967296", "team/job/memory.max": "536870912", "team/job/worker/memory.max": "1073741824"},
			want:  512 << 20, source: "cgroup-v2-nested",
		},
		{
			name: "root tighter than leaf", membership: nested,
			files: map[string]string{"memory.max": "1073741824", "team/job/worker/memory.max": "2147483648"},
			want:  1 << 30, source: "cgroup-v2",
		},
		{
			name:  "missing membership still reads root",
			files: map[string]string{"memory.max": "1073741824"},
			want:  1 << 30, source: "cgroup-v2",
		},
		{
			name: "ignore invalid values and unrelated group", membership: nested,
			files: map[string]string{"memory.max": "0", "team/memory.max": "1073741824", "team/job/memory.max": "bogus", "other/memory.max": "4096"},
			want:  1 << 30, source: "cgroup-v2-nested",
		},
		{
			name: "unlimited falls back to host", membership: nested,
			files: map[string]string{"memory.max": "max", "team/memory.max": "max", "team/job/worker/memory.max": "max"},
			want:  8 << 30, source: "proc-meminfo",
		},
		{
			name: "physical memory tighter", membership: nested,
			files: map[string]string{"team/job/memory.max": "17179869184"},
			want:  8 << 30, source: "proc-meminfo+cgroup-unbounded",
		},
		{
			name: "v1 fallback after unlimited v2 and v1 sentinel", membership: "0::/\n",
			files: map[string]string{"memory.max": "max", "memory/memory.limit_in_bytes": "9223372036854771712", "memory/memory.limit_in_bytes.effective": "268435456"},
			want:  256 << 20, source: "cgroup-v1",
		},
		{
			name: "outside namespace cannot select sibling", membership: "0::/../other\n",
			files: map[string]string{"memory.max": "1073741824", "other/memory.max": "4096"},
			want:  1 << 30, source: "cgroup-v2",
		},
		{
			name: "symlink cannot leave mount", membership: "0::/outside\n",
			files: map[string]string{"memory.max": "1073741824"},
			want:  1 << 30, source: "cgroup-v2",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := t.TempDir()
			proc, mount := filepath.Join(base, "proc"), filepath.Join(base, "cgroup")
			write := func(name, value string) {
				t.Helper()
				if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(name, []byte(value), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			write(filepath.Join(proc, "meminfo"), "MemTotal: 8388608 kB\n")
			if tc.membership != "" {
				write(filepath.Join(proc, "self/cgroup"), tc.membership)
			}
			for name, value := range tc.files {
				write(filepath.Join(mount, name), value+"\n")
			}
			write(filepath.Join(base, "other/memory.max"), "4096\n")
			if err := os.Symlink("../other", filepath.Join(mount, "outside")); err != nil {
				t.Fatal(err)
			}

			got, src := detectMemoryBudget(proc, mount)
			if got != tc.want || src != tc.source {
				t.Fatalf("budget=(%d, %q), want (%d, %q)", got, src, tc.want, tc.source)
			}
		})
	}
}
