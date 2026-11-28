package secretfetch

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// Runner coordinates fetching all configured secrets and volume unlock keys, retrying
// transient failures with bounded exponential backoff.
type Runner struct {
	Config        *Config
	Quoter        Quoter
	IMDS          *IMDSClient
	Logger        *slog.Logger
	BaseTransport *http.Transport
	GCPBaseURL    string
	AWSBaseURL    string
	Clock         func() time.Time
	InitialDelay  time.Duration
	MaxDelay      time.Duration
	Platform      string // optional override; detected from IMDS if empty
}

func (r *Runner) log() *slog.Logger {
	if r.Logger != nil {
		return r.Logger
	}
	return slog.Default()
}

func (r *Runner) now() time.Time {
	if r.Clock != nil {
		return r.Clock()
	}
	return time.Now()
}

func (r *Runner) imds() *IMDSClient {
	if r.IMDS != nil {
		return r.IMDS
	}
	return &IMDSClient{}
}

// RunOnce attempts one pass over all pending secrets and volumes. It returns the count of
// remaining required items that were not delivered in this pass.
func (r *Runner) RunOnce(ctx context.Context) (pendingRequired int, err error) {
	platform := r.detectPlatformIfNeeded(ctx)

	var lastErr error
	for _, sec := range r.Config.Secrets {
		if fileExists(sec.Location) {
			continue
		}
		val, ferr := r.fetchSecret(ctx, sec, platform)
		if ferr != nil {
			lastErr = ferr
			r.log().Warn("secret fetch failed", "secret", sec.Name, "error", ferr)
			if sec.Required {
				pendingRequired++
			}
			continue
		}
		if werr := writeSecret(sec, val); werr != nil {
			lastErr = werr
			r.log().Error("secret write failed", "secret", sec.Name, "error", werr)
			if sec.Required {
				pendingRequired++
			}
			continue
		}
		r.log().Info("secret delivered", "secret", sec.Name)
	}

	for _, vol := range r.Config.Volumes {
		if err := r.unlockVolume(ctx, vol); err != nil {
			lastErr = err
			r.log().Warn("volume unlock pull failed", "volume", vol.Name, "error", err)
			pendingRequired++
			continue
		}
		r.log().Info("volume passphrase delivered", "volume", vol.Name)
	}

	return pendingRequired, lastErr
}

// Run loops with bounded exponential backoff until all required secrets and volumes have
// been delivered or ctx is cancelled.
func (r *Runner) Run(ctx context.Context) error {
	delay := r.InitialDelay
	if delay <= 0 {
		delay = time.Second
	}
	maxDelay := r.MaxDelay
	if maxDelay <= 0 {
		maxDelay = 30 * time.Second
	}

	unlocked := map[string]bool{}
	platform := r.detectPlatformIfNeeded(ctx)

	for {
		pending := 0
		for _, sec := range r.Config.Secrets {
			if fileExists(sec.Location) {
				continue
			}
			val, err := r.fetchSecret(ctx, sec, platform)
			if err != nil {
				r.log().Warn("secret fetch failed; will retry", "secret", sec.Name, "error", err)
				if sec.Required {
					pending++
				}
				continue
			}
			if err := writeSecret(sec, val); err != nil {
				r.log().Error("secret write failed; will retry", "secret", sec.Name, "error", err)
				if sec.Required {
					pending++
				}
				continue
			}
			r.log().Info("secret delivered", "secret", sec.Name)
		}

		for _, vol := range r.Config.Volumes {
			if unlocked[vol.Name] {
				continue
			}
			if err := r.unlockVolume(ctx, vol); err != nil {
				r.log().Warn("volume unlock pull failed; will retry", "volume", vol.Name, "error", err)
				pending++
				continue
			}
			unlocked[vol.Name] = true
			r.log().Info("volume passphrase delivered", "volume", vol.Name)
		}

		if pending == 0 {
			return nil
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
		delay *= 2
		if delay > maxDelay {
			delay = maxDelay
		}
	}
}

func (r *Runner) detectPlatformIfNeeded(ctx context.Context) string {
	if r.Platform != "" {
		return r.Platform
	}
	needsPlatform := false
	for _, sec := range r.Config.Secrets {
		for _, src := range sec.Sources {
			if src.Platform() != "" {
				needsPlatform = true
				break
			}
		}
	}
	if !needsPlatform {
		return ""
	}
	detected := r.imds().DetectPlatform(ctx)
	if detected != "" {
		r.log().Info("detected cloud metadata platform", "platform", detected)
	}
	return detected
}

func (r *Runner) fetchSecret(ctx context.Context, sec SecretSpec, platform string) ([]byte, error) {
	var errs []error
	for _, src := range sec.Sources {
		if want := src.Platform(); want != "" && platform != "" && want != platform {
			r.log().Debug("skipping cloud source for other platform",
				"secret", sec.Name, "source", src.Kind, "source_platform", want, "detected", platform)
			continue
		}
		val, err := r.fetchFromSource(ctx, src, sec.Name)
		if err == nil {
			return val, nil
		}
		if errors.Is(err, ErrSourceUnavailable) {
			r.log().Debug("source unavailable; trying next", "secret", sec.Name, "source", src.Kind, "error", err)
		} else {
			r.log().Warn("source attempt failed; trying next", "secret", sec.Name, "source", src.Kind, "error", err)
		}
		errs = append(errs, fmt.Errorf("%s: %w", src.Kind, err))
	}
	if len(errs) == 0 {
		return nil, fmt.Errorf("no configured source matched platform %q", platform)
	}
	return nil, errors.Join(errs...)
}

func (r *Runner) fetchFromSource(ctx context.Context, src SourceSpec, guestName string) ([]byte, error) {
	client, err := HTTPClientFor(src.Proxy, 30*time.Second, r.BaseTransport)
	if err != nil {
		return nil, err
	}
	switch src.Kind {
	case "attested-pull":
		return r.fetchAttestedPull(ctx, client, src, guestName)
	case "vault":
		return r.fetchVault(ctx, client, src, guestName)
	case "gcp-secret-manager":
		return r.fetchGCP(ctx, client, src, guestName)
	case "azure-key-vault":
		return r.fetchAzure(ctx, client, src, guestName)
	case "aws-secrets-manager":
		return r.fetchAWS(ctx, client, src, guestName)
	default:
		return nil, fmt.Errorf("unsupported source kind %q", src.Kind)
	}
}

func (r *Runner) unlockVolume(ctx context.Context, vol VolumeSpec) error {
	// Ensure key-gen is already waiting on the FIFO before requesting the key so we never
	// hold an unconsumed passphrase in memory.
	info, err := os.Lstat(vol.Pipe)
	if err != nil {
		return fmt.Errorf("volume FIFO %s not ready: %w", vol.Pipe, err)
	}
	if info.Mode()&os.ModeNamedPipe == 0 {
		return fmt.Errorf("%s is not a FIFO", vol.Pipe)
	}
	val, err := r.fetchFromSource(ctx, vol.Source, vol.Name)
	if err != nil {
		return err
	}
	if len(val) == 0 {
		return fmt.Errorf("empty passphrase returned for volume %q", vol.Name)
	}
	return writePipe(vol.Pipe, val)
}

func writeSecret(sec SecretSpec, data []byte) error {
	// Write key_files first (0644) and the primary credential location last (0600) so the
	// credential-<name>.service wait unit only releases once every target is in place.
	for _, kf := range sec.KeyFiles {
		if err := writeAtomic(kf, data, 0o644); err != nil {
			return fmt.Errorf("key file %s: %w", kf, err)
		}
	}
	return writeAtomic(sec.Location, data, 0o600)
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

func writePipe(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|syscall.O_NONBLOCK, 0)
	if errors.Is(err, syscall.ENXIO) {
		return fmt.Errorf("nothing reads %s yet", path)
	}
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
