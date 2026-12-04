//go:build linux

package updatesupervisor

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"time"

	"yunqiao/internal/autoupdate"
)

type Supervisor struct {
	cfg     Config
	client  UpdateClient
	now     func() time.Time
	logger  *log.Logger
	ticks   <-chan time.Time
	starter ProcessStarter
	key     []byte

	healthPoll time.Duration
	soakCount  int

	mu           sync.Mutex
	active       *runningChild
	activeRunDir string
}

func New(cfg Config, dependencies Dependencies) (*Supervisor, error) {
	if err := ValidateConfig(cfg); err != nil {
		return nil, err
	}
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		return nil, fmt.Errorf("%w on linux/%s", ErrUnsupported, runtime.GOARCH)
	}
	now := dependencies.Now
	if now == nil {
		now = time.Now
	}
	logger := dependencies.Logger
	if logger == nil {
		logger = log.New(os.Stderr, "yunqiao-supervisor: ", log.LstdFlags|log.LUTC)
	}
	key, err := cfg.key()
	if err != nil {
		return nil, err
	}
	client := dependencies.Client
	if client == nil {
		client = &autoupdate.Client{PublicKey: key, Sources: autoupdate.DefaultSources(), Now: now}
	}
	starter := dependencies.Starter
	if starter == nil {
		starter = linuxProcessStarter{}
	}
	return &Supervisor{
		cfg: cfg, client: client, now: now, logger: logger, ticks: dependencies.Ticks,
		starter: starter, key: key, healthPoll: 50 * time.Millisecond, soakCount: 3,
	}, nil
}

func (s *Supervisor) setActive(child *runningChild) {
	s.mu.Lock()
	s.active = child
	if child == nil {
		s.activeRunDir = ""
	} else {
		s.activeRunDir = child.runDir
	}
	s.mu.Unlock()
}

func (s *Supervisor) getActive() *runningChild {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.active
}

func (s *Supervisor) Run(ctx context.Context) (returnErr error) {
	if err := ValidateConfig(s.cfg); err != nil {
		return err
	}
	if err := ensureRunLayout(s.cfg); err != nil {
		return err
	}
	lock, err := acquireLock(s.cfg.Root)
	if err != nil {
		return err
	}
	defer lock.Close()
	defer func() {
		if child := s.getActive(); child != nil {
			stopErr := s.stopChild(child)
			s.setActive(nil)
			if stopErr != nil {
				returnErr = errors.Join(returnErr, stopErr, ErrRecoveryRequired)
			}
		}
	}()
	state, err := s.loadState()
	if err != nil {
		return err
	}
	child, state, err := s.recoverAndStart(ctx, state)
	if err != nil {
		return err
	}
	s.setActive(child)

	ticks := s.ticks
	var ticker *time.Ticker
	if ticks == nil {
		ticker = time.NewTicker(s.cfg.CheckInterval)
		ticks = ticker.C
		defer ticker.Stop()
	}
	if err := s.checkAndUpdate(ctx, &state); err != nil {
		return err
	}
	for {
		child = s.getActive()
		select {
		case <-ctx.Done():
			if err := s.stopChild(child); err != nil {
				return errors.Join(err, ErrRecoveryRequired)
			}
			s.setActive(nil)
			return nil
		case err := <-child.process.Done():
			_ = child.cleanupRun()
			s.setActive(nil)
			return fmt.Errorf("current child exited unexpectedly: %v: %w", err, ErrRecoveryRequired)
		case <-ticks:
			if err := s.checkAndUpdate(ctx, &state); err != nil {
				return err
			}
		}
	}
}

func (s *Supervisor) loadState() (State, error) {
	path := filepath.Join(s.cfg.Root, "state.json")
	if err := requireTrustedFileMode(path, 0o600); err != nil {
		return State{}, err
	}
	raw, err := secureReadFile(path, 4*1024*1024, trustedUID())
	if err != nil {
		return State{}, err
	}
	var state State
	if err := decodeStrictJSON(raw, &state); err != nil {
		return State{}, fmt.Errorf("strict state.json: %w", err)
	}
	if state.Schema != 1 || state.Current.ID == "" || state.Seen == nil {
		return State{}, fmt.Errorf("invalid state schema/current/seen")
	}
	if state.FailedDigests == nil {
		state.FailedDigests = make(map[string]bool)
	}
	return state, nil
}

func (s *Supervisor) saveState(state *State) error {
	return atomicWriteJSON(filepath.Join(s.cfg.Root, "state.json"), *state)
}

func (s *Supervisor) loadJournal() (Journal, bool, error) {
	path := filepath.Join(s.cfg.Root, "journal.json")
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return Journal{}, false, nil
	}
	raw, err := secureReadFile(path, 4*1024*1024, trustedUID())
	if err != nil {
		return Journal{}, false, err
	}
	if err := requireTrustedFileMode(path, 0o600); err != nil {
		return Journal{}, false, err
	}
	var journal Journal
	if err := decodeStrictJSON(raw, &journal); err != nil {
		return Journal{}, false, err
	}
	if journal.Schema != 1 || journal.Phase != "staged" {
		return Journal{}, false, fmt.Errorf("unsupported journal schema/phase")
	}
	if _, err := releaseTarget(journal.From.ID); err != nil {
		return Journal{}, false, err
	}
	if _, err := releaseTarget(journal.To.ID); err != nil {
		return Journal{}, false, err
	}
	return journal, true, nil
}

func (s *Supervisor) recoverAndStart(ctx context.Context, state State) (*runningChild, State, error) {
	currentID, err := resolveCurrent(s.cfg.Root)
	if err != nil {
		return nil, state, fmt.Errorf("resolve current: %w", err)
	}
	journal, hasJournal, err := s.loadJournal()
	if err != nil {
		return nil, state, fmt.Errorf("recover journal: %w", err)
	}
	record, err := loadInstalledRelease(ctx, s.cfg, currentID, s.key)
	if err != nil {
		return nil, state, fmt.Errorf("validate current release: %w", err)
	}
	if state.Current.ID == currentID {
		if err := verifyReleaseFingerprint(state.Current, record); err != nil {
			return nil, state, err
		}
	}
	if hasJournal && journal.To.ID == currentID {
		if err := verifyReleaseFingerprint(journal.To, record); err != nil {
			return nil, state, fmt.Errorf("journal B fingerprint: %w", err)
		}
	}
	if hasJournal && journal.From.ID == currentID {
		if err := verifyReleaseFingerprint(journal.From, record); err != nil {
			return nil, state, fmt.Errorf("journal A fingerprint: %w", err)
		}
	}
	if record.ReleaseSeq > state.HighestSeq {
		state.HighestSeq, state.HighestDigest = record.ReleaseSeq, record.ManifestSHA256
	}
	if seen, ok := state.Seen[record.Version]; ok && seen != record.ManifestSHA256 {
		return nil, state, fmt.Errorf("current signed tag conflicts with persistent seen digest")
	}
	state.Seen[record.Version] = record.ManifestSHA256

	if hasJournal && currentID == journal.To.ID {
		child, startErr := s.startChild(ctx, record)
		if startErr == nil {
			previous := journal.From
			state.Current, state.Previous = record, &previous
			delete(state.FailedDigests, record.ManifestSHA256)
			if err := s.saveState(&state); err != nil {
				_ = s.stopChild(child)
				return nil, state, err
			}
			if err := removeIfExists(filepath.Join(s.cfg.Root, "journal.json")); err != nil {
				_ = s.stopChild(child)
				return nil, state, err
			}
			return child, state, nil
		}
		if s.getActive() != nil {
			return nil, state, errors.Join(startErr, ErrRecoveryRequired)
		}
		s.logger.Printf("current B failed crash-recovery health; returning to A without touching data: %v", startErr)
		state.FailedDigests[record.ManifestSHA256] = true
		if err := s.saveState(&state); err != nil {
			return nil, state, err
		}
		if err := switchCurrent(s.cfg.Root, journal.From.ID); err != nil {
			return nil, state, errors.Join(err, ErrRecoveryRequired)
		}
		record, err = loadInstalledRelease(ctx, s.cfg, journal.From.ID, s.key)
		if err != nil {
			return nil, state, errors.Join(err, ErrRecoveryRequired)
		}
		child, err = s.startChild(ctx, record)
		if err != nil {
			return nil, state, errors.Join(err, ErrRecoveryRequired)
		}
		state.Current = record
		if err := s.saveState(&state); err != nil {
			_ = s.stopChild(child)
			return nil, state, err
		}
		if err := removeIfExists(filepath.Join(s.cfg.Root, "journal.json")); err != nil {
			_ = s.stopChild(child)
			return nil, state, err
		}
		return child, state, nil
	}

	// An uncommitted journal with current=A is deliberately not resumed. B is
	// never executed from staging; A starts with a new launch and run directory.
	state.Current = record
	if err := s.saveState(&state); err != nil {
		return nil, state, err
	}
	child, err := s.startChild(ctx, record)
	if err != nil {
		return nil, state, fmt.Errorf("initial A health failed: %v: %w", err, ErrRecoveryRequired)
	}
	if hasJournal {
		if err := removeIfExists(filepath.Join(s.cfg.Root, "journal.json")); err != nil {
			_ = s.stopChild(child)
			return nil, state, err
		}
	}
	return child, state, nil
}

func verifyReleaseFingerprint(expected, actual Release) error {
	if expected.AppSHA256 != "" && expected.AppSHA256 != actual.AppSHA256 || expected.EngineSHA256 != "" && expected.EngineSHA256 != actual.EngineSHA256 {
		return fmt.Errorf("cached release executable fingerprint differs from durable state")
	}
	return nil
}

func validateCandidateHighWater(state State, candidate autoupdate.Candidate) error {
	sequence := candidate.Manifest.ReleaseSeq
	if sequence < state.HighestSeq {
		return fmt.Errorf("release_seq %d is below durable high water %d", sequence, state.HighestSeq)
	}
	if sequence == state.HighestSeq {
		if state.HighestDigest == "" || candidate.ManifestSHA256 != state.HighestDigest {
			return fmt.Errorf("release_seq %d digest %s conflicts with durable digest %s", sequence, candidate.ManifestSHA256, state.HighestDigest)
		}
	}
	return nil
}

func (s *Supervisor) checkAndUpdate(ctx context.Context, state *State) error {
	checkCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	candidate, err := s.client.Discover(checkCtx, s.cfg.Role, "linux", runtime.GOARCH)
	if err != nil {
		if !errors.Is(err, autoupdate.ErrNoUpdate) && !errors.Is(err, context.Canceled) {
			s.logger.Printf("update check failed; A remains online: %v", err)
		}
		return nil
	}
	if err := verifyCandidate(s.cfg, candidate, s.key, s.now()); err != nil {
		s.logger.Printf("reject signed candidate; A remains online: %v", err)
		return nil
	}
	digest := candidate.ManifestSHA256
	if seen, ok := state.Seen[candidate.Manifest.Version]; ok && seen != digest {
		s.logger.Printf("REPLAY/TAG CONFLICT: %s digest %s differs from persisted %s; A remains online", candidate.Manifest.Version, digest, seen)
		return nil
	}
	if err := validateCandidateHighWater(*state, candidate); err != nil {
		s.logger.Printf("reject release_seq replay/conflict; A remains online: %v", err)
		return nil
	}
	if state.FailedDigests[digest] {
		s.logger.Printf("skip previously failed candidate digest %s", digest)
		return nil
	}
	comparison, err := autoupdate.CompareVersions(candidate.Manifest.Version, state.Current.Version)
	if err != nil {
		s.logger.Printf("invalid candidate version: %v", err)
		return nil
	}
	if comparison <= 0 {
		return s.persistCandidateObservation(state, candidate)
	}
	if candidate.Asset.DataSchema != state.Current.DataSchema || candidate.Asset.DataSchema != schemaForRole(s.cfg.Role) || !candidate.Asset.RollbackSafe {
		s.logger.Printf("INCOMPATIBLE UPDATE: candidate %s schema=%q rollback_safe=%t; A remains online", candidate.Manifest.Version, candidate.Asset.DataSchema, candidate.Asset.RollbackSafe)
		return s.persistCandidateObservation(state, candidate)
	}
	return s.attemptUpdate(ctx, checkCtx, state, candidate)
}

func (s *Supervisor) persistCandidateObservation(state *State, candidate autoupdate.Candidate) error {
	state.Seen[candidate.Manifest.Version] = candidate.ManifestSHA256
	state.HighestSeq, state.HighestDigest = candidate.Manifest.ReleaseSeq, candidate.ManifestSHA256
	if err := s.saveState(state); err != nil {
		return errors.Join(err, ErrRecoveryRequired)
	}
	return nil
}

type permanentCandidateError struct{ err error }

func (e *permanentCandidateError) Error() string { return e.err.Error() }
func (e *permanentCandidateError) Unwrap() error { return e.err }

func permanentlyInvalidCandidate(err error) error {
	if err == nil {
		return nil
	}
	// A timeout/cancel or local resource/filesystem failure proves nothing
	// about signed candidate content. Preserve it as retryable, including when
	// wrapped by --version, extraction, cache validation or archive I/O.
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT) ||
		errors.Is(err, syscall.EIO) || errors.Is(err, syscall.EMFILE) ||
		errors.Is(err, syscall.ENFILE) || errors.Is(err, syscall.EROFS) {
		return err
	}
	return &permanentCandidateError{err: err}
}

func (s *Supervisor) attemptUpdate(ctx, checkCtx context.Context, state *State, candidate autoupdate.Candidate) error {
	if err := s.persistCandidateObservation(state, candidate); err != nil {
		return err
	}
	record, err := s.prepareCandidate(checkCtx, candidate)
	if err != nil {
		var permanent *permanentCandidateError
		if !errors.As(err, &permanent) {
			s.logger.Printf("retryable download/local I/O/preflight interruption; A remains online and the same signed digest may retry: %v", err)
			return nil
		}
		s.logger.Printf("permanent candidate extract/preflight failure; A remains online: %v", err)
		state.FailedDigests[candidate.ManifestSHA256] = true
		if saveErr := s.saveState(state); saveErr != nil {
			return errors.Join(saveErr, ErrRecoveryRequired)
		}
		return nil
	}
	a := state.Current
	journal := Journal{Schema: 1, Phase: "staged", From: a, To: record}
	journalPath := filepath.Join(s.cfg.Root, "journal.json")
	if err := atomicWriteJSON(journalPath, journal); err != nil {
		return errors.Join(err, ErrRecoveryRequired)
	}
	childA := s.getActive()
	if childA == nil || childA.record.ID != a.ID {
		return fmt.Errorf("active child identity changed before update: %w", ErrRecoveryRequired)
	}
	if err := s.stopChild(childA); err != nil {
		return errors.Join(err, ErrRecoveryRequired)
	}
	s.setActive(nil)

	childB, err := s.startChild(ctx, record)
	if err != nil {
		if s.getActive() != nil {
			return errors.Join(err, ErrRecoveryRequired)
		}
		s.logger.Printf("B health/preflight failed after stop; restoring only A binary: %v", err)
		return s.rollbackFailedB(state, journal, candidate.ManifestSHA256, err)
	}
	s.setActive(childB)
	if err := switchCurrent(s.cfg.Root, record.ID); err != nil {
		return s.rollbackCommittedB(state, journal, candidate.ManifestSHA256, err)
	}
	previous := a
	state.Current, state.Previous = record, &previous
	delete(state.FailedDigests, candidate.ManifestSHA256)
	if err := s.saveState(state); err != nil {
		return s.rollbackCommittedB(state, journal, candidate.ManifestSHA256, err)
	}
	if err := removeIfExists(journalPath); err != nil {
		s.logger.Printf("B is healthy and committed but journal cleanup failed; recovery will revalidate B: %v", err)
	}
	s.logger.Printf("updated %s -> %s; previous release retained and data_dir untouched", a.Version, record.Version)
	return nil
}

func (s *Supervisor) prepareCandidate(ctx context.Context, candidate autoupdate.Candidate) (Release, error) {
	id := candidate.Manifest.Version + "-" + candidate.ManifestSHA256[:16]
	if _, err := os.Lstat(filepath.Join(s.cfg.Root, "releases", id)); err == nil {
		record, installErr := installCandidate(ctx, s.cfg, candidate, "", s.key, s.now)
		if installErr != nil {
			return Release{}, permanentlyInvalidCandidate(installErr)
		}
		return record, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return Release{}, err
	}
	directory, err := os.MkdirTemp(filepath.Join(s.cfg.Root, ".staging"), "download-")
	if err != nil {
		return Release{}, err
	}
	defer os.RemoveAll(directory)
	archive := filepath.Join(directory, "package.tar.gz")
	if err := s.client.Download(ctx, candidate, archive); err != nil {
		return Release{}, err
	}
	if err := verifyLocalArchive(archive, candidate.Asset); err != nil {
		return Release{}, err
	}
	record, err := installCandidate(ctx, s.cfg, candidate, archive, s.key, s.now)
	if err != nil {
		return Release{}, permanentlyInvalidCandidate(err)
	}
	return record, nil
}

func (s *Supervisor) rollbackFailedB(state *State, journal Journal, digest string, cause error) error {
	state.FailedDigests[digest] = true
	state.Current = journal.From
	if err := s.saveState(state); err != nil {
		return errors.Join(cause, err, ErrRecoveryRequired)
	}
	record, err := loadInstalledRelease(context.Background(), s.cfg, journal.From.ID, s.key)
	if err != nil {
		return errors.Join(cause, err, ErrRecoveryRequired)
	}
	childA, err := s.startChild(context.Background(), record)
	if err != nil {
		return errors.Join(cause, err, ErrRecoveryRequired)
	}
	s.setActive(childA)
	if err := removeIfExists(filepath.Join(s.cfg.Root, "journal.json")); err != nil {
		return errors.Join(err, ErrRecoveryRequired)
	}
	s.logger.Printf("rollback complete: A %s healthy with a new launch; data_dir not restored or overwritten", record.Version)
	return nil
}

func (s *Supervisor) rollbackCommittedB(state *State, journal Journal, digest string, cause error) error {
	childB := s.getActive()
	if childB != nil {
		if err := s.stopChild(childB); err != nil {
			return errors.Join(cause, err, ErrRecoveryRequired)
		}
		s.setActive(nil)
	}
	state.FailedDigests[digest] = true
	state.Current = journal.From
	if err := switchCurrent(s.cfg.Root, journal.From.ID); err != nil {
		return errors.Join(cause, err, ErrRecoveryRequired)
	}
	if err := s.saveState(state); err != nil {
		return errors.Join(cause, err, ErrRecoveryRequired)
	}
	record, err := loadInstalledRelease(context.Background(), s.cfg, journal.From.ID, s.key)
	if err != nil {
		return errors.Join(cause, err, ErrRecoveryRequired)
	}
	childA, err := s.startChild(context.Background(), record)
	if err != nil {
		return errors.Join(cause, err, ErrRecoveryRequired)
	}
	s.setActive(childA)
	if err := removeIfExists(filepath.Join(s.cfg.Root, "journal.json")); err != nil {
		return errors.Join(cause, err, ErrRecoveryRequired)
	}
	return nil
}
