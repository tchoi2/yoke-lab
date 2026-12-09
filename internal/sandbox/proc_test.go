package sandbox

import (
	"strings"
	"testing"
)

func TestVerifyP1RootMountMustBeIsolatedEmptyTmpfs(t *testing.T) {
	daemonNS := NamespaceSet{Mnt: 1001, Net: 1005}
	host := HostFingerprint{OS: "linux", Arch: "amd64"}
	spec := LaunchSpec{WorkDir: "/work", PrivateTmp: true}
	// Empty VerifySpec simulates a host with empty $HOME and all synthetic fixtures under /tmp.
	emptyVerify := VerifySpec{}

	baseMounts := func(rootEntries ...MountEntry) []MountEntry {
		out := append([]MountEntry(nil), rootEntries...)
		out = append(out,
			MountEntry{MountPoint: "/usr", Root: "/usr", FSType: "ext4", MountSource: "/dev/root", MountOptions: []string{"ro"}},
			MountEntry{MountPoint: "/work", Root: "/work", FSType: "ext4", MountSource: "/dev/root", MountOptions: []string{"rw"}},
			MountEntry{MountPoint: "/tmp", Root: "/", FSType: "tmpfs", MountSource: "tmpfs", MountOptions: []string{"rw"}},
		)
		return out
	}

	rejectCases := []struct {
		name        string
		mounts      []MountEntry
		wantContain string
	}{
		{
			name: "ext4_ro_bind_root",
			mounts: baseMounts(MountEntry{
				MountPoint: "/", Root: "/", FSType: "ext4", MountSource: "/dev/root", MountOptions: []string{"ro"},
			}),
			wantContain: `jail root mount "/" is ext4`,
		},
		{
			name: "xfs_root",
			mounts: baseMounts(MountEntry{
				MountPoint: "/", Root: "/", FSType: "xfs", MountSource: "/dev/nvme0n1p1", MountOptions: []string{"ro"},
			}),
			wantContain: `jail root mount "/" is xfs`,
		},
		{
			name: "overlay_root",
			mounts: baseMounts(MountEntry{
				MountPoint: "/", Root: "/", FSType: "overlay", MountSource: "overlay", MountOptions: []string{"ro"},
			}),
			wantContain: `jail root mount "/" is overlay`,
		},
		{
			name: "btrfs_root",
			mounts: baseMounts(MountEntry{
				MountPoint: "/", Root: "/@", FSType: "btrfs", MountSource: "/dev/sda2", MountOptions: []string{"ro"},
			}),
			wantContain: `jail root mount "/" is btrfs`,
		},
		{
			name: "subpath_host_tmpfs_root",
			mounts: baseMounts(MountEntry{
				MountPoint: "/", Root: "/sub", FSType: "tmpfs", MountSource: "tmpfs", MountOptions: []string{"ro"},
			}),
			wantContain: `root="/sub"`,
		},
		{
			name: "overmounted_tmpfs_by_ext4_last_entry_wins",
			mounts: baseMounts(
				MountEntry{MountPoint: "/", Root: "/", FSType: "tmpfs", MountSource: "tmpfs", MountOptions: []string{"rw"}},
				MountEntry{MountPoint: "/", Root: "/", FSType: "ext4", MountSource: "/dev/root", MountOptions: []string{"ro"}},
			),
			wantContain: `jail root mount "/" is ext4`,
		},
		{
			name:        "missing_root_mount_entry",
			mounts:      baseMounts(),
			wantContain: `jail root mount "/" missing from mountinfo`,
		},
	}

	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			rb := ProcReadback{
				Namespaces: NamespaceSet{Mnt: 2001, Net: 2005},
				Mounts:     tc.mounts,
			}
			mm, _ := VerifyPropertyReadback("P1", spec, emptyVerify, host, daemonNS, rb)
			if len(mm) == 0 {
				t.Fatalf("expected P1 read-back mismatch for %s, got 0 mismatches", tc.name)
			}
			joined := strings.Join(mm, " | ")
			if !strings.Contains(joined, tc.wantContain) {
				t.Fatalf("expected mismatch containing %q for %s, got: %v", tc.wantContain, tc.name, mm)
			}
		})
	}

	acceptCases := []struct {
		name   string
		mounts []MountEntry
	}{
		{
			name: "clean_tmpfs_root_slash",
			mounts: baseMounts(MountEntry{
				MountPoint: "/", Root: "/", FSType: "tmpfs", MountSource: "tmpfs", MountOptions: []string{"rw"},
			}),
		},
		{
			name: "clean_tmpfs_root_empty",
			mounts: baseMounts(MountEntry{
				MountPoint: "/", Root: "", FSType: "tmpfs", MountSource: "tmpfs", MountOptions: []string{"ro"},
			}),
		},
		{
			name: "underlying_ext4_overmounted_by_clean_tmpfs_last_entry_wins",
			mounts: baseMounts(
				MountEntry{MountPoint: "/", Root: "/", FSType: "ext4", MountSource: "/dev/root", MountOptions: []string{"ro"}},
				MountEntry{MountPoint: "/", Root: "/", FSType: "tmpfs", MountSource: "tmpfs", MountOptions: []string{"rw"}},
			),
		},
	}

	for _, tc := range acceptCases {
		t.Run(tc.name, func(t *testing.T) {
			rb := ProcReadback{
				Namespaces: NamespaceSet{Mnt: 2001, Net: 2005},
				Mounts:     tc.mounts,
			}
			mm, _ := VerifyPropertyReadback("P1", spec, emptyVerify, host, daemonNS, rb)
			if len(mm) != 0 {
				t.Fatalf("expected 0 P1 read-back mismatches for %s, got: %v", tc.name, mm)
			}
		})
	}
}
