//go:build linux

package updatesupervisor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"time"

	"yunqiao/internal/autoupdate"
)

func Init(ctx context.Context, cfg Config, options InitOptions) (returnErr error) {
	if err := ValidateConfig(cfg); err != nil {
		return err
	}
	now := time.Now
	if options.Now != nil {
		now = options.Now
	}
	key, err := cfg.key()
	if err != nil {
		return err
	}
	raw, err := secureReadFile(options.ManifestPath, 128*1024, trustedUID())
	if err != nil {
		return fmt.Errorf("read bootstrap manifest: %w", err)
	}
	signature, err := secureReadFile(options.SignaturePath, 64, trustedUID())
	if err != nil {
		return fmt.Errorf("read bootstrap signature: %w", err)
	}
	manifest, err := autoupdate.VerifyManifest(raw, signature, key, now())
	if err != nil {
		return fmt.Errorf("bootstrap manifest verification: %w", err)
	}
	asset, err := manifest.Select(cfg.Role, "linux", runtime.GOARCH)
	if err != nil {
		return err
	}
	if asset.DataSchema != schemaForRole(cfg.Role) || !asset.RollbackSafe {
		return fmt.Errorf("INCOMPATIBLE UPDATE: signed package schema/rollback safety does not match %s", cfg.Role)
	}
	digestBytes := sha256.Sum256(raw)
	candidate := autoupdate.Candidate{
		Manifest: manifest, Asset: asset, RawManifest: bytes.Clone(raw), Signature: bytes.Clone(signature),
		ManifestSHA256: hex.EncodeToString(digestBytes[:]),
	}
	if err := verifyLocalArchive(options.PackagePath, asset); err != nil {
		return err
	}
	createdRoot, err := prepareInitRoot(cfg)
	if err != nil {
		return err
	}
	complete := false
	defer func() {
		if complete {
			return
		}
		for _, path := range []string{"current", "state.json", "journal.json", "lock", "releases", ".staging"} {
			_ = removeTree(filepath.Join(cfg.Root, path))
		}
		if createdRoot {
			_ = os.Remove(cfg.Root)
		}
	}()
	lock, err := acquireLock(cfg.Root)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := ensureChildDirectory(cfg.DataDir, cfg, true); err != nil {
		return err
	}
	dataRoot, err := openDataAnchorWithoutRun(cfg)
	if err != nil {
		return err
	}
	if err := ensureAnchoredRunBase(dataRoot, cfg); err != nil {
		_ = dataRoot.Close()
		return err
	}
	if err := dataRoot.Close(); err != nil {
		return err
	}
	record, err := installCandidate(ctx, cfg, candidate, options.PackagePath, key, now)
	if err != nil {
		return fmt.Errorf("bootstrap preflight: %w", err)
	}
	if err := switchCurrent(cfg.Root, record.ID); err != nil {
		return err
	}
	state := State{
		Schema: 1, Current: record, HighestSeq: record.ReleaseSeq, HighestDigest: record.ManifestSHA256,
		Seen: map[string]string{record.Version: record.ManifestSHA256}, FailedDigests: make(map[string]bool),
	}
	if err := atomicWriteJSON(filepath.Join(cfg.Root, "state.json"), state); err != nil {
		return err
	}
	if err := fsyncDir(cfg.Root); err != nil {
		return err
	}
	complete = true
	return nil
}

func prepareInitRoot(cfg Config) (created bool, err error) {
	if err := validateTrustedParentChain(cfg.Root); err != nil {
		return false, err
	}
	if err := rejectSymlinkComponents(cfg.Root, true); err != nil {
		return false, err
	}
	info, statErr := os.Lstat(cfg.Root)
	if errors.Is(statErr, os.ErrNotExist) {
		if err := os.MkdirAll(cfg.Root, 0o755); err != nil {
			return false, err
		}
		created = true
	} else if statErr != nil {
		return false, statErr
	} else {
		if !info.IsDir() || fileUID(info) != trustedUID() || info.Mode().Perm()&0o022 != 0 {
			return false, fmt.Errorf("unsafe existing init root")
		}
		entries, err := os.ReadDir(cfg.Root)
		if err != nil {
			return false, err
		}
		for _, entry := range entries {
			if entry.Name() != "libexec" {
				return false, fmt.Errorf("init refuses existing root state or unknown entry %q", entry.Name())
			}
		}
	}
	if err := ensureTrustedDirectory(cfg.Root, 0o755, false); err != nil {
		return created, err
	}
	libexec := filepath.Join(cfg.Root, "libexec")
	if _, err := os.Lstat(libexec); err == nil {
		if err := ensureTrustedDirectory(libexec, 0o755, false); err != nil {
			return created, err
		}
		entries, err := os.ReadDir(libexec)
		if err != nil {
			return created, err
		}
		if len(entries) != 1 || entries[0].Name() != "yunqiao-supervisor" {
			return created, fmt.Errorf("libexec must contain only yunqiao-supervisor")
		}
		binary := filepath.Join(libexec, "yunqiao-supervisor")
		if _, err := hashRegularExecutable(binary); err != nil {
			return created, err
		}
		if err := verifyELFArchitecture(binary); err != nil {
			return created, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return created, err
	}
	if err := ensureTrustedDirectory(filepath.Join(cfg.Root, "releases"), 0o755, true); err != nil {
		return created, err
	}
	if err := ensureTrustedDirectory(filepath.Join(cfg.Root, ".staging"), 0o711, true); err != nil {
		return created, err
	}
	return created, nil
}

func verifyLocalArchive(path string, asset autoupdate.Asset) error {
	if err := rejectSymlinkComponents(path, false); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() != asset.Size {
		return fmt.Errorf("local package is not a regular file of signed size %d", asset.Size)
	}
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	hash := sha256.New()
	size, copyErr := io.Copy(hash, file)
	closeErr := file.Close()
	if err := errors.Join(copyErr, closeErr); err != nil {
		return err
	}
	if size != asset.Size || hex.EncodeToString(hash.Sum(nil)) != asset.SHA256 {
		return fmt.Errorf("local package size/SHA256 does not match signed asset")
	}
	return nil
}

func verifyCandidate(cfg Config, candidate autoupdate.Candidate, key []byte, now time.Time) error {
	if len(candidate.RawManifest) == 0 || len(candidate.Signature) != 64 {
		return fmt.Errorf("candidate lacks exact raw manifest/signature")
	}
	digestBytes := sha256.Sum256(candidate.RawManifest)
	if hex.EncodeToString(digestBytes[:]) != candidate.ManifestSHA256 {
		return fmt.Errorf("candidate manifest digest mismatch")
	}
	manifest, err := autoupdate.VerifyManifest(candidate.RawManifest, candidate.Signature, key, now)
	if err != nil {
		return err
	}
	asset, err := manifest.Select(cfg.Role, "linux", runtime.GOARCH)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(manifest, candidate.Manifest) || asset != candidate.Asset {
		return fmt.Errorf("candidate fields differ from signed manifest")
	}
	return nil
}

type publishOperations struct {
	chmod    func(string, os.FileMode) error
	rename   func(string, string) error
	fsyncDir func(string) error
}

func publishReleaseDirectory(destination, final string, ops publishOperations) (returnErr error) {
	// Linux rename of a directory across parents updates its ".." entry and
	// therefore requires write permission on the old directory itself. Keep the
	// candidate 0555 for dropped-child preflight, then briefly restore only owner
	// write for this rename. The final directory is made 0555 before it can be
	// adopted by current or by a later cache lookup.
	if err := ops.chmod(destination, 0o700); err != nil {
		return fmt.Errorf("prepare release directory rename: %w", err)
	}
	published := false
	defer func() {
		if returnErr == nil || !published {
			return
		}
		// current has not moved yet. Remove every incompletely committed final so
		// neither restart nor cache reuse can mistake it for a verified release.
		cleanupErr := removeTree(final)
		syncErr := ops.fsyncDir(filepath.Dir(final))
		returnErr = errors.Join(returnErr, cleanupErr, syncErr)
	}()
	if err := ops.rename(destination, final); err != nil {
		return fmt.Errorf("publish release rename: %w", err)
	}
	published = true
	if err := ops.chmod(final, 0o555); err != nil {
		return fmt.Errorf("restore immutable release mode: %w", err)
	}
	if err := ops.fsyncDir(final); err != nil {
		return fmt.Errorf("persist immutable release mode: %w", err)
	}
	if err := ops.fsyncDir(filepath.Dir(final)); err != nil {
		return fmt.Errorf("persist release directory entry: %w", err)
	}
	return nil
}

func installCandidate(ctx context.Context, cfg Config, candidate autoupdate.Candidate, archivePath string, key []byte, now func() time.Time) (record Release, returnErr error) {
	if err := verifyCandidate(cfg, candidate, key, now()); err != nil {
		return Release{}, err
	}
	id := candidate.Manifest.Version + "-" + candidate.ManifestSHA256[:16]
	if _, err := releaseTarget(id); err != nil {
		return Release{}, err
	}
	final := filepath.Join(cfg.Root, "releases", id)
	if _, err := os.Lstat(final); err == nil {
		record, err := loadInstalledRelease(ctx, cfg, id, key)
		if err != nil {
			return Release{}, fmt.Errorf("cached release failed complete revalidation: %w", err)
		}
		return record, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return Release{}, err
	}
	staging, err := os.MkdirTemp(filepath.Join(cfg.Root, ".staging"), "candidate-")
	if err != nil {
		return Release{}, err
	}
	if err := os.Chmod(staging, 0o711); err != nil {
		return Release{}, err
	}
	defer removeTree(staging)
	destination := filepath.Join(staging, "release")
	packageRoot := "yunqiao-" + cfg.Role + "-linux-" + runtime.GOARCH
	if err := autoupdate.ExtractPackage(archivePath, destination, packageRoot); err != nil {
		return Release{}, err
	}
	// ExtractPackage finalizes 0555/0444. A non-root supervisor temporarily
	// restores owner write on only this private staging root to add trusted
	// external metadata, then returns it to 0555 before publication.
	if err := os.Chmod(destination, 0o700); err != nil {
		return Release{}, err
	}
	if err := writeFileSync(filepath.Join(destination, "update-manifest.json"), candidate.RawManifest, 0o444, true); err != nil {
		return Release{}, err
	}
	if err := writeFileSync(filepath.Join(destination, "update-manifest.sig"), candidate.Signature, 0o444, true); err != nil {
		return Release{}, err
	}
	if err := os.Chmod(destination, 0o555); err != nil {
		return Release{}, err
	}
	record, err = preflightRelease(ctx, cfg, destination, candidate.Manifest, candidate.Asset)
	if err != nil {
		return Release{}, err
	}
	record.ID, record.ManifestSHA256 = id, candidate.ManifestSHA256
	if err := fsyncTree(destination); err != nil {
		return Release{}, err
	}
	operations := publishOperations{chmod: os.Chmod, rename: os.Rename, fsyncDir: fsyncDir}
	if err := publishReleaseDirectory(destination, final, operations); err != nil {
		return Release{}, err
	}
	return record, nil
}
