package disks

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// setupLabels stands in a /dev holding sda, sdb, sdc and dm-0 (block devices here) and an
// empty by-label directory, with sda the boot device. It returns the /dev.
func setupLabels(t *testing.T) string {
	t.Helper()
	dev, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"sda", "sdb", "sdc", "dm-0"} {
		if err := os.WriteFile(filepath.Join(dev, name), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	byLabel := filepath.Join(dev, "disk", "by-label")
	if err := os.MkdirAll(byLabel, 0o755); err != nil {
		t.Fatal(err)
	}
	oldLabel, oldDev, oldBoot, oldBlock := ByLabelDir, DevDir, BootDevicePath, isBlockDevice
	ByLabelDir, DevDir, BootDevicePath = byLabel, dev, filepath.Join(dev, "sda")
	isBlockDevice = func(path string) bool {
		info, err := os.Stat(path)
		return err == nil && info.Mode().IsRegular()
	}
	t.Cleanup(func() { ByLabelDir, DevDir, BootDevicePath, isBlockDevice = oldLabel, oldDev, oldBoot, oldBlock })
	return dev
}

// linkLabel points by-label/label at ../../target, as udev does.
func linkLabel(t *testing.T, label, target string) {
	t.Helper()
	if err := os.Symlink(filepath.Join("..", "..", target), filepath.Join(ByLabelDir, label)); err != nil {
		t.Fatal(err)
	}
}

// ran is every command the runner saw, one string each.
func ran(mr *mockRunner) []string {
	var cmds []string
	for _, call := range mr.calls {
		cmds = append(cmds, strings.Join(call.args, " "))
	}
	return cmds
}

func TestLocate(t *testing.T) {
	cases := []struct {
		name   string
		target string // the by-label link's target, "" for no link
		want   string // the device under the test /dev, or "strategy"
	}{
		{"the label wins over the strategy", "sdc", "sdc"},
		{"no label link falls back to the strategy", "", "strategy"},
		{"a link to the boot device is ignored", "sda", "strategy"},
		{"a link to a mapping is ignored", "dm-0", "strategy"},
		{"a dangling link is ignored", "sdz", "strategy"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dev := setupLabels(t)
			if c.target != "" {
				linkLabel(t, "data", c.target)
			}
			mgr := NewManager(&Config{}, nil, newMockRunner())
			mgr.findDisk = func(DiskConfig) (string, error) { return "/dev/sdb", nil }
			device, by, err := mgr.locate(DiskConfig{Strategy: "pathglob", Label: "data"})
			if err != nil {
				t.Fatal(err)
			}
			want, wantBy := filepath.Join(dev, c.want), "label"
			if c.want == "strategy" {
				want, wantBy = "/dev/sdb", "pathglob"
			}
			if device != want || by != wantBy {
				t.Fatalf("locate = %s by %s, want %s by %s", device, by, want, wantBy)
			}
		})
	}
}

func TestLocate_NoLabelUsesOnlyTheStrategy(t *testing.T) {
	setupLabels(t)
	linkLabel(t, "data", "sdc")
	mgr := NewManager(&Config{}, nil, newMockRunner())
	mgr.findDisk = func(DiskConfig) (string, error) { return "/dev/sdb", nil }
	if device, _, _ := mgr.locate(DiskConfig{Strategy: "largest"}); device != "/dev/sdb" {
		t.Fatalf("locate = %s without a label, want the strategy's /dev/sdb", device)
	}
}

func TestWaitDisk_CatchesALateLabelLink(t *testing.T) {
	dev := setupLabels(t)
	mgr := NewManager(&Config{}, nil, newMockRunner())
	mgr.ownerWait = 5 * time.Second
	polls := 0
	mgr.findDisk = func(DiskConfig) (string, error) {
		if polls++; polls == 1 {
			linkLabel(t, "data", "sdc")
		}
		return "", fmt.Errorf("no match")
	}
	device, err := mgr.waitDisk(DiskConfig{Strategy: "pathglob", Label: "data"})
	if err != nil || device != filepath.Join(dev, "sdc") {
		t.Fatalf("waitDisk = %s, %v, want the late label link's device", device, err)
	}
}

func TestSetupDisk_FormatWritesTheLabel(t *testing.T) {
	ctx := context.Background()
	for _, label := range []string{"", "data"} {
		t.Run("encrypted label="+label, func(t *testing.T) {
			mountPoint := filepath.Join(t.TempDir(), "persistent")
			cfg := &Config{Disks: map[string]DiskConfig{"persistent": {
				Strategy: "largest", Format: "on_initialize", EncryptionKey: "k", MountAt: mountPoint, Label: label,
			}}}
			setupLabels(t)
			mr := newMockRunner()
			format := []string{"cryptsetup", "luksFormat", "--type", "luks2", "--batch-mode"}
			if label != "" {
				format = append(format, "--label", label)
			}
			mr.on("", fmt.Errorf("not LUKS"), "cryptsetup", "isLuks", "/dev/sdb")
			mr.on("", nil, append(format, "--key-file=-", "/dev/sdb")...)
			mr.on("", nil, "cryptsetup", "token", "import", "--token-id", "1", "/dev/sdb")
			mr.on("", nil, "cryptsetup", "luksOpen", "--key-file=-", "/dev/sdb", "crypt_disk_persistent")
			mr.on("", nil, "mkfs.ext4", "-F", "/dev/mapper/crypt_disk_persistent")
			mr.on("", nil, "mount", "/dev/mapper/crypt_disk_persistent", mountPoint)
			setupMountsFile(t, "")
			if err := newTestManager(t, cfg, &staticKeyProvider{key: "k"}, mr, "/dev/sdb").SetupDisk(ctx, "persistent"); err != nil {
				t.Fatalf("SetupDisk: %v (ran %v)", err, ran(mr))
			}
		})
		t.Run("plain label="+label, func(t *testing.T) {
			mountPoint := filepath.Join(t.TempDir(), "scratch")
			cfg := &Config{Disks: map[string]DiskConfig{"scratch": {
				Strategy: "largest", Format: "always", MountAt: mountPoint, Label: label,
			}}}
			setupLabels(t)
			mr := newMockRunner()
			mkfs := []string{"mkfs.ext4", "-F"}
			if label != "" {
				mkfs = append(mkfs, "-L", label)
			}
			mr.on("", nil, append(mkfs, "/dev/sdc")...)
			mr.on("", nil, "mount", "/dev/sdc", mountPoint)
			setupMountsFile(t, "")
			if err := newTestManager(t, cfg, &staticKeyProvider{}, mr, "/dev/sdc").SetupDisk(ctx, "scratch"); err != nil {
				t.Fatalf("SetupDisk: %v (ran %v)", err, ran(mr))
			}
			if slices.ContainsFunc(ran(mr), func(c string) bool { return strings.HasPrefix(c, "e2label") }) {
				t.Fatalf("a freshly formatted disk was relabelled: %v", ran(mr))
			}
		})
	}
}

func TestSetupDisk_MigratesExistingVolumes(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name  string
		label string
		fails bool
	}{
		{"no label writes none", "", false},
		{"a label is written", "data", false},
		{"a failed write only warns", "data", true},
	}
	for _, c := range cases {
		var migrateErr error
		if c.fails {
			migrateErr = fmt.Errorf("busy")
		}
		t.Run("encrypted "+c.name, func(t *testing.T) {
			mountPoint := filepath.Join(t.TempDir(), "persistent")
			cfg := &Config{Disks: map[string]DiskConfig{"persistent": {
				Strategy: "largest", Format: "on_initialize", EncryptionKey: "k", MountAt: mountPoint, Label: c.label,
			}}}
			setupLabels(t)
			mr := newMockRunner()
			tok, _ := json.Marshal(luksToken{Type: "tundra-init", Keyslots: []any{}, Initialized: "true", DiskName: "persistent"})
			mr.on("", nil, "cryptsetup", "isLuks", "/dev/sdb")
			mr.on(string(tok), nil, "cryptsetup", "token", "export", "--token-id", "1", "/dev/sdb")
			mr.on("", nil, "cryptsetup", "luksOpen", "--key-file=-", "/dev/sdb", "crypt_disk_persistent")
			mr.on("", migrateErr, "cryptsetup", "config", "--label", "data", "/dev/sdb")
			mr.on("", nil, "mount", "/dev/mapper/crypt_disk_persistent", mountPoint)
			setupMountsFile(t, "")
			if err := newTestManager(t, cfg, &staticKeyProvider{key: "k"}, mr, "/dev/sdb").SetupDisk(ctx, "persistent"); err != nil {
				t.Fatalf("SetupDisk: %v (ran %v)", err, ran(mr))
			}
			wrote := slices.Contains(ran(mr), "cryptsetup config --label data /dev/sdb")
			if wrote != (c.label != "") {
				t.Fatalf("the label is written %v with label %q: %v", wrote, c.label, ran(mr))
			}
		})
		t.Run("plain "+c.name, func(t *testing.T) {
			mountPoint := filepath.Join(t.TempDir(), "scratch")
			cfg := &Config{Disks: map[string]DiskConfig{"scratch": {
				Strategy: "largest", Format: "never", MountAt: mountPoint, Label: c.label,
			}}}
			setupLabels(t)
			mr := newMockRunner()
			mr.on("", nil, "mount", "/dev/sdc", mountPoint)
			mr.on("", migrateErr, "e2label", "/dev/sdc", "data")
			setupMountsFile(t, "")
			if err := newTestManager(t, cfg, &staticKeyProvider{}, mr, "/dev/sdc").SetupDisk(ctx, "scratch"); err != nil {
				t.Fatalf("SetupDisk: %v (ran %v)", err, ran(mr))
			}
			wrote := slices.Contains(ran(mr), "e2label /dev/sdc data")
			if wrote != (c.label != "") {
				t.Fatalf("the label is written %v with label %q: %v", wrote, c.label, ran(mr))
			}
		})
	}
}

func TestSetupDisk_FoundByLabel(t *testing.T) {
	dev := setupLabels(t)
	linkLabel(t, "data", "sdc")
	mountPoint := filepath.Join(t.TempDir(), "scratch")
	cfg := &Config{Disks: map[string]DiskConfig{"scratch": {
		Strategy: "largest", Format: "never", MountAt: mountPoint, Label: "data",
	}}}
	sdc := filepath.Join(dev, "sdc")
	mr := newMockRunner()
	mr.on("", nil, "mount", sdc, mountPoint)
	mr.on("", nil, "e2label", sdc, "data")
	setupMountsFile(t, "")
	mgr := newTestManager(t, cfg, &staticKeyProvider{}, mr, "/dev/sdb")
	if err := mgr.SetupDisk(context.Background(), "scratch"); err != nil {
		t.Fatalf("SetupDisk: %v (ran %v)", err, ran(mr))
	}
	if got := mgr.GetDisk("scratch").DevicePath; got != sdc {
		t.Fatalf("device = %s, want the labelled %s over the strategy's /dev/sdb", got, sdc)
	}
}
