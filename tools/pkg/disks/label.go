package disks

import (
	"fmt"
	"path/filepath"
	"strings"
)

// ByLabelDir is where udev links devices by label. Tests can override it.
var ByLabelDir = "/dev/disk/by-label"

// DevDir is the directory a labelled device must resolve under. Tests can override it.
var DevDir = "/dev"

// findByLabel resolves the by-label link of label to its block device. A device-mapper
// node (the ext4 inside an open LUKS mapping) and the boot device never match.
func findByLabel(label string) (string, error) {
	link := filepath.Join(ByLabelDir, label)
	device, err := filepath.EvalSymlinks(link)
	if err != nil {
		return "", fmt.Errorf("label finder: %w", err)
	}
	switch {
	case !strings.HasPrefix(device, DevDir+"/"):
		return "", fmt.Errorf("label finder: %s resolves to %s, outside %s", link, device, DevDir)
	case strings.HasPrefix(filepath.Base(device), "dm-"):
		return "", fmt.Errorf("label finder: %s resolves to the mapping %s", link, device)
	case device == BootDevicePath:
		return "", fmt.Errorf("label finder: %s resolves to the boot device", link)
	case !isBlockDevice(device):
		return "", fmt.Errorf("label finder: %s is not a block device", device)
	}
	return device, nil
}
