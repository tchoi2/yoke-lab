package fakedriver

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

// Sleep-tier simulation for the fake driver. Everything here is opt-in: with
// Config.SleepTiers empty the fake keeps its original tier-less suspend/resume
// and none of this code runs.
//
// Model. A suspended sandbox is described by a sealed journal on disk
// (<state_dir>/<sandbox_id>.sleep.json) that records the tier, the filesystem
// generation, the placement and the held cost. The journal is the only
// authority: a suspend is answered only after the journal rename, and a resume
// never answers running without the journal's generation (or a fresh repair
// generation). The workspace directory is the fake's "durable disk".

// SleepFault kinds (see SleepFault.Kind).
const (
	SleepFaultStateLost                 = "state_lost"
	SleepFaultStateCorrupt              = "state_corrupt"
	SleepFaultStateUnclean              = "state_unclean"
	SleepFaultStateUncleanRepairBad     = "state_unclean_repair_fails"
	SleepFaultStaleGeneration           = "stale_generation"
	SleepFaultCrashMidSuspend           = "crash_mid_suspend"
	SleepFaultDemote                    = "demote"
	SleepFaultEgressMismatchAfterResume = "egress_mismatch_after_resume"
	SleepFaultOmitEgressAfterResume     = "omit_egress_after_resume"
	SleepFaultWarmNodePowerOff          = "warm_node_power_off"
	SleepFaultWarmSnapshotChecksum      = "warm_snapshot_checksum"
	SleepFaultCrashMidWarmSuspend       = "crash_mid_warm_suspend"
	SleepFaultWarmClockNotStepped       = "warm_clock_not_stepped"
)

// Demote-resume policies for a resume that arrives while a provider-initiated
// demotion is in progress.
const (
	SleepDemoteResumeWait = "wait"
	SleepDemoteResumeLost = "lost"
)

// Warm node-loss policies for the warm_node_power_off fault.
const (
	SleepWarmNodeLossLost         = "lost"
	SleepWarmNodeLossAnnounceCold = "announce-cold"
)

const (
	sleepJournalVersion = 1
	sleepJournalSuffix  = ".sleep.json"
	warmSnapshotSuffix  = ".warm.snap"
	sleepHistoryMax     = 8
	// sleepArmedDemoteDelay is how long an armed (suspend-time) demote fault
	// waits after the suspend commit before announcing the demotion, so the
	// announcement follows the suspend response on the wire.
	sleepArmedDemoteDelay = 25 * time.Millisecond
	// sleepStaleGenerationFloor is answered by stale_generation when the
	// sandbox has no earlier generation; sequence 0 is never minted.
	sleepStaleGenerationFloor = "g0-00000000"
	// warmClockNotSteppedOffset is the simulated guest wall-clock skew left by
	// the warm_clock_not_stepped lying-driver fault (matches Phase 1 measurement).
	warmClockNotSteppedOffset = -68 * time.Second
)

// SleepFault is one deterministic, one-shot sleep fault. It is injected
// in-process with (*Driver).InjectSleepFault or out of process by writing it as
// JSON to <SleepFaultDir>/<sandbox_id>.json; the next suspend or resume of that
// sandbox reads and deletes the file.
type SleepFault struct {
	Kind string `json:"kind"`
	// ToTier, Reason and Duration apply to Kind "demote" only.
	ToTier   string        `json:"to_tier,omitempty"`
	Reason   string        `json:"reason,omitempty"`
	Duration time.Duration `json:"-"`
}

type sleepFaultWire struct {
	Kind     string `json:"kind"`
	ToTier   string `json:"to_tier,omitempty"`
	Reason   string `json:"reason,omitempty"`
	Duration string `json:"duration,omitempty"`
}

// MarshalJSON encodes Duration as a Go duration string ("50ms").
func (f SleepFault) MarshalJSON() ([]byte, error) {
	w := sleepFaultWire{Kind: f.Kind, ToTier: f.ToTier, Reason: f.Reason}
	if f.Duration > 0 {
		w.Duration = f.Duration.String()
	}
	return json.Marshal(w)
}

// UnmarshalJSON decodes Duration from a Go duration string.
func (f *SleepFault) UnmarshalJSON(b []byte) error {
	var w sleepFaultWire
	if err := json.Unmarshal(b, &w); err != nil {
		return err
	}
	*f = SleepFault{Kind: w.Kind, ToTier: w.ToTier, Reason: w.Reason}
	if w.Duration != "" {
		d, err := time.ParseDuration(w.Duration)
		if err != nil {
			return fmt.Errorf("sleep fault duration: %w", err)
		}
		f.Duration = d
	}
	return nil
}

func (f SleepFault) validate() error {
	switch f.Kind {
	case SleepFaultStateLost, SleepFaultStateCorrupt, SleepFaultStateUnclean,
		SleepFaultStateUncleanRepairBad, SleepFaultStaleGeneration, SleepFaultCrashMidSuspend,
		SleepFaultEgressMismatchAfterResume, SleepFaultOmitEgressAfterResume,
		SleepFaultWarmNodePowerOff, SleepFaultWarmSnapshotChecksum,
		SleepFaultCrashMidWarmSuspend, SleepFaultWarmClockNotStepped:
		return nil
	case SleepFaultDemote:
		if !sandboxdriver.IsValidSleepTier(f.ToTier) {
			return fmt.Errorf("sleep fault demote: to_tier %q is not a known sleep tier", f.ToTier)
		}
		switch f.Reason {
		case "", sandboxdriver.DemotionReasonMemoryPressure, sandboxdriver.DemotionReasonNodeDrain:
		default:
			return fmt.Errorf("sleep fault demote: reason %q is not a known demotion reason", f.Reason)
		}
		if f.Duration < 0 {
			return errors.New("sleep fault demote: duration must be non-negative")
		}
		return nil
	default:
		return fmt.Errorf("unknown sleep fault kind %q", f.Kind)
	}
}

// sleepMeta is what a restarted fake needs to re-create a suspended sandbox.
type sleepMeta struct {
	RemoteRef         string            `json:"remote_ref"`
	RealizedIsolation string            `json:"realized_isolation"`
	CreatedAt         time.Time         `json:"created_at"`
	Labels            map[string]string `json:"labels,omitempty"`
	Env               map[string]string `json:"env,omitempty"`
	EgressProfile     string            `json:"egress_profile,omitempty"`
	PolicyRefs        []string          `json:"policy_refs,omitempty"`
	DelegateCreds     bool              `json:"delegate_egress_credentials,omitempty"`
}

// sleepJournal is the persisted sealed state of one suspended sandbox. A
// published journal is immutable; changes replace the whole value.
type sleepJournal struct {
	Version         int       `json:"version"`
	SandboxID       string    `json:"sandbox_id"`
	Tier            string    `json:"tier"`
	Generation      string    `json:"filesystem_generation_id"`
	Seq             int64     `json:"seq"`
	Placement       string    `json:"placement_key,omitempty"`
	Sealed          bool      `json:"sealed"`
	Consumed        bool      `json:"consumed,omitempty"`
	Corrupt         bool      `json:"corrupt,omitempty"`
	RepairFails     bool      `json:"repair_fails,omitempty"`
	SnapshotFile    string    `json:"snapshot_file,omitempty"`
	SnapshotSHA256  string    `json:"snapshot_sha256,omitempty"`
	SuspendedAt     time.Time `json:"suspended_at,omitempty,omitzero"`
	History         []string  `json:"history,omitempty"`
	HeldMemoryBytes int64     `json:"held_memory_bytes,omitempty"`
	HeldDiskBytes   int64     `json:"held_disk_bytes,omitempty"`
	Meta            sleepMeta `json:"meta"`
}

// demotionState tracks one in-progress provider-initiated demotion.
type demotionState struct {
	target  string
	reason  string
	started time.Time
	done    chan struct{}
}

// sleepState is the per-sandbox sleep bookkeeping. opMu serializes suspend,
// resume and demotion commits; every other field is guarded by the owning
// fakeSandbox.mu.
type sleepState struct {
	opMu sync.Mutex

	placement       string
	journal         *sleepJournal
	seq             int64
	lastGen         string
	tracked         map[int]struct{} // process groups started by exec.run
	stopped         []int            // process groups frozen by a hot or warm suspend
	pending         []SleepFault
	demo            *demotionState
	runningHeldDisk int64         // non-zero while running after a warm copy-on-write resume
	runningSnapFile string        // warm snapshot file kept while running until next suspend or destroy
	clockOffset     time.Duration // virtual guest wall-clock offset from host clock (0 = resynced)
	suspendedAt     time.Time     // host wall clock when current suspend started

	stop     chan struct{}
	stopOnce sync.Once
}

func (s *sleepState) init() {
	s.stop = make(chan struct{})
	s.tracked = make(map[int]struct{})
}

func (s *sleepState) closeStop() {
	if s.stop != nil {
		s.stopOnce.Do(func() { close(s.stop) })
	}
}

func (d *Driver) sleepEnabled() bool { return len(d.cfg.SleepTiers) > 0 }

func (d *Driver) servesTier(tier string) bool {
	for _, t := range d.cfg.SleepTiers {
		if t == tier {
			return true
		}
	}
	return false
}

// validateSleepConfig normalizes and checks the sleep options. It is called
// from New before any state is created.
func validateSleepConfig(cfg *Config) error {
	if len(cfg.SleepTiers) == 0 {
		switch {
		case cfg.SleepPlacementKeys != 0, cfg.SleepMemoryBytes != 0,
			len(cfg.SleepResumeLatency) != 0, len(cfg.SleepSuspendLatency) != 0,
			cfg.SleepDemoteWithoutResume, cfg.SleepFSCKRecovery,
			cfg.SleepFaultDir != "", cfg.SleepStateDir != "", cfg.SleepDemoteResumePolicy != "",
			cfg.SleepWarmNodeLoss != "", cfg.SleepSimulatedElapsed != 0, cfg.SleepHotLimit != 0,
			cfg.FaultSubstituteTier, cfg.FaultReuseGeneration, cfg.FaultSilentFreshSandbox,
			cfg.FaultRepairWithoutOptIn, cfg.FaultDestroyKeepsGeneration,
			cfg.FaultDemoteIgnoresExpectedGeneration,
			cfg.FaultWarmMultiRestore, cfg.FaultSkipClockStep:
			return errors.New("sleep options require sleep tiers (--sleep-tiers)")
		}
		return nil
	}
	if !cfg.SupportSuspendResume {
		return errors.New("sleep tiers require suspend/resume support")
	}
	seen := map[string]bool{}
	for _, t := range cfg.SleepTiers {
		switch t {
		case sandboxdriver.SleepTierHot, sandboxdriver.SleepTierWarm, sandboxdriver.SleepTierCold:
		default:
			return fmt.Errorf("unknown sleep tier %q", t)
		}
		if seen[t] {
			return fmt.Errorf("duplicate sleep tier %q", t)
		}
		seen[t] = true
	}
	if cfg.SleepPlacementKeys < 0 {
		return errors.New("sleep placement keys must be non-negative")
	}
	if cfg.SleepMemoryBytes < 0 {
		return errors.New("sleep memory bytes must be non-negative")
	}
	if cfg.SleepSimulatedElapsed < 0 {
		return errors.New("sleep simulated elapsed must be non-negative")
	}
	for name, m := range map[string]map[string]time.Duration{"resume": cfg.SleepResumeLatency, "suspend": cfg.SleepSuspendLatency} {
		for tier, dur := range m {
			if !seen[tier] {
				return fmt.Errorf("sleep %s latency for tier %q, which is not served", name, tier)
			}
			if dur < 0 {
				return fmt.Errorf("sleep %s latency for tier %q must be non-negative", name, tier)
			}
		}
	}
	switch cfg.SleepDemoteResumePolicy {
	case "":
		cfg.SleepDemoteResumePolicy = SleepDemoteResumeWait
	case SleepDemoteResumeWait, SleepDemoteResumeLost:
	default:
		return fmt.Errorf("sleep demote resume policy %q must be %q or %q", cfg.SleepDemoteResumePolicy, SleepDemoteResumeWait, SleepDemoteResumeLost)
	}
	switch cfg.SleepWarmNodeLoss {
	case "":
		cfg.SleepWarmNodeLoss = SleepWarmNodeLossLost
	case SleepWarmNodeLossLost:
	case SleepWarmNodeLossAnnounceCold:
		if !seen[sandboxdriver.SleepTierCold] {
			return errors.New("sleep warm node loss policy \"announce-cold\" requires cold tier")
		}
	default:
		return fmt.Errorf("sleep warm node loss policy %q must be %q or %q", cfg.SleepWarmNodeLoss, SleepWarmNodeLossLost, SleepWarmNodeLossAnnounceCold)
	}
	return nil
}

// sleepCapability builds capabilities.sleep_tiers.
func (d *Driver) sleepCapability() *sandboxdriver.SleepTiersCapability {
	if !d.sleepEnabled() {
		return nil
	}
	const gib = int64(1) << 30
	capab := &sandboxdriver.SleepTiersCapability{
		DemoteWithoutResume: d.cfg.SleepDemoteWithoutResume,
		DemotionFence:       d.cfg.SleepDemotionFence,
		FSCKRecovery:        d.cfg.SleepFSCKRecovery,
		ClockResync:         d.cfg.SleepClockResync,
		ReportsPlacement:    d.cfg.SleepPlacementKeys > 0,
		ReportsHeldCost:     true,
	}
	for _, tier := range d.cfg.SleepTiers {
		adv := sandboxdriver.SleepTierAdvert{
			Tier:         tier,
			ResumeP50Ms:  float64(d.cfg.SleepResumeLatency[tier]) / float64(time.Millisecond),
			SuspendP50Ms: float64(d.cfg.SleepSuspendLatency[tier]) / float64(time.Millisecond),
		}
		switch tier {
		case sandboxdriver.SleepTierHot:
			adv.HeldMemoryBytesPerGiB = gib
		case sandboxdriver.SleepTierWarm:
			adv.HeldDiskBytesPerGiB = gib
			adv.Survives = sandboxdriver.SurvivesNodeReboot
		case sandboxdriver.SleepTierCold:
			adv.HeldDiskBytesPerGiB = gib
			// The fake's durable disk is the sandbox directory; it models a disk
			// that outlives the node (the cold contract), not a node-local one.
			adv.Survives = sandboxdriver.SurvivesNodeLoss
		}
		capab.Tiers = append(capab.Tiers, adv)
	}
	return capab
}

// resolveSuspendTier maps a request tier to the tier to enter. An empty request
// means the driver default: the lowest tier served.
func (d *Driver) resolveSuspendTier(req string) (string, error) {
	if req == "" {
		for _, cand := range []string{sandboxdriver.SleepTierCold, sandboxdriver.SleepTierWarm, sandboxdriver.SleepTierHot} {
			if d.servesTier(cand) {
				return cand, nil
			}
		}
		return d.cfg.SleepTiers[0], nil
	}
	if !sandboxdriver.IsValidSleepTier(req) {
		return "", fmt.Errorf("%w: unknown sleep tier %q", sandboxdriver.ErrInvalidParams, req)
	}
	if !d.servesTier(req) {
		return "", fmt.Errorf("%w: sleep tier %q is not served", sandboxdriver.ErrNotSupported, req)
	}
	return req, nil
}

// placementKey returns the opaque key of simulated placement idx: "pk-" plus 12
// hex characters of a keyed hash, never a host name.
func placementKey(idx int) string {
	mac := hmac.New(sha256.New, []byte("yoke-fakedriver-placement"))
	mac.Write([]byte(strconv.Itoa(idx)))
	return "pk-" + hex.EncodeToString(mac.Sum(nil))[:12]
}

// initSleep prepares sleep state for a new sandbox. The caller holds d.mu.
func (d *Driver) initSleep(sb *fakeSandbox) {
	if !d.sleepEnabled() {
		return
	}
	sb.sleep.init()
	if n := d.cfg.SleepPlacementKeys; n > 0 {
		sb.sleep.placement = placementKey(d.placementNext % n)
		d.placementNext++
	}
}

func (d *Driver) sleepStateDir() string {
	if d.cfg.SleepStateDir != "" {
		return d.cfg.SleepStateDir
	}
	return d.rootDir
}

func (d *Driver) journalPath(id string) string {
	return filepath.Join(d.sleepStateDir(), id+sleepJournalSuffix)
}

func (d *Driver) crash() {
	if d.cfg.CrashFunc != nil {
		d.cfg.CrashFunc()
		return
	}
	os.Exit(137)
}

var errSimulatedCrash = errors.New("simulated driver crash during suspend")

// writeJournal persists j by temp file, fsync and rename. With crash set it
// calls the crash hook after the temp file is durable and before the rename, so
// no generation is committed.
func (d *Driver) writeJournal(j *sleepJournal, crash bool) error {
	final := d.journalPath(j.SandboxID)
	if err := os.MkdirAll(filepath.Dir(final), 0o700); err != nil {
		return fmt.Errorf("sleep journal dir: %w", err)
	}
	data, err := json.Marshal(j)
	if err != nil {
		return err
	}
	tmp := final + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("sleep journal temp: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if crash {
		d.crash()
		// In-process crash hooks return; the commit never happened.
		_ = os.Remove(tmp)
		return errSimulatedCrash
	}
	if err := os.Rename(tmp, final); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("sleep journal rename: %w", err)
	}
	if dir, derr := os.Open(filepath.Dir(final)); derr == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	return nil
}

func (d *Driver) removeJournalFiles(id string) {
	p := d.journalPath(id)
	_ = os.Remove(p)
	_ = os.Remove(p + ".tmp")
}

// readJournal reads and decodes the persisted journal record for id. The
// single-use check for warm reads only this record (G7), never whether the
// simulated snapshot file exists on disk.
func (d *Driver) readJournal(id string) (*sleepJournal, error) {
	raw, err := os.ReadFile(d.journalPath(id))
	if err != nil {
		return nil, err
	}
	var j sleepJournal
	if err := json.Unmarshal(raw, &j); err != nil {
		return nil, err
	}
	if j.Version != sleepJournalVersion || j.SandboxID != id {
		return nil, errors.New("malformed sleep journal")
	}
	return &j, nil
}

func (d *Driver) warmSnapshotPath(filename string) string {
	return filepath.Join(d.sleepStateDir(), filename)
}

func warmSnapshotFilename(sandboxID, gen string) string {
	return sandboxID + "." + gen + warmSnapshotSuffix
}

// writeWarmSnapshot writes a simulated warm memory snapshot file with fsync
// before the journal rename and returns its filename, hex SHA-256, and byte size.
func (d *Driver) writeWarmSnapshot(sb *fakeSandbox, gen string, seq int64) (string, string, int64, error) {
	filename := warmSnapshotFilename(sb.id, gen)
	final := d.warmSnapshotPath(filename)
	if err := os.MkdirAll(filepath.Dir(final), 0o700); err != nil {
		return "", "", 0, fmt.Errorf("warm snapshot dir: %w", err)
	}
	payload, err := json.Marshal(struct {
		Version              int    `json:"version"`
		SandboxID            string `json:"sandbox_id"`
		Generation           string `json:"filesystem_generation_id"`
		Seq                  int64  `json:"seq"`
		SimulatedMemoryBytes int64  `json:"simulated_memory_bytes"`
		DirSizeBytes         int64  `json:"dir_size_bytes"`
	}{
		Version:              sleepJournalVersion,
		SandboxID:            sb.id,
		Generation:           gen,
		Seq:                  seq,
		SimulatedMemoryBytes: d.cfg.SleepMemoryBytes,
		DirSizeBytes:         dirSize(sb.baseDir),
	})
	if err != nil {
		return "", "", 0, err
	}
	sum := sha256.Sum256(payload)
	shaHex := hex.EncodeToString(sum[:])

	tmp := final + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return "", "", 0, fmt.Errorf("warm snapshot temp: %w", err)
	}
	if _, err := f.Write(payload); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return "", "", 0, err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return "", "", 0, err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return "", "", 0, err
	}
	if err := os.Rename(tmp, final); err != nil {
		_ = os.Remove(tmp)
		return "", "", 0, fmt.Errorf("warm snapshot rename: %w", err)
	}
	if dir, derr := os.Open(filepath.Dir(final)); derr == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	return filename, shaHex, int64(len(payload)), nil
}

// verifyWarmSnapshot checks that j's simulated snapshot file is present and
// matches j.SnapshotSHA256.
func (d *Driver) verifyWarmSnapshot(j *sleepJournal) (missing, badChecksum bool, err error) {
	if j == nil || j.SnapshotFile == "" || j.SnapshotSHA256 == "" {
		return true, false, nil
	}
	raw, rerr := os.ReadFile(d.warmSnapshotPath(j.SnapshotFile))
	if rerr != nil {
		if errors.Is(rerr, fs.ErrNotExist) {
			return true, false, nil
		}
		return false, false, rerr
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != j.SnapshotSHA256 {
		return false, true, nil
	}
	return false, false, nil
}

// corruptWarmSnapshotFile flips a byte in j's simulated snapshot file on disk
// so the SHA-256 verification catches corruption (warm_snapshot_checksum fault).
func (d *Driver) corruptWarmSnapshotFile(j *sleepJournal) error {
	if j == nil || j.SnapshotFile == "" {
		return nil
	}
	p := d.warmSnapshotPath(j.SnapshotFile)
	raw, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	if len(raw) == 0 {
		raw = []byte{0xff}
	} else {
		raw[0] ^= 0xff
	}
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func (d *Driver) removeWarmSnapshotFile(filename string) {
	if filename == "" {
		return
	}
	p := d.warmSnapshotPath(filename)
	_ = os.Remove(p)
	_ = os.Remove(p + ".tmp")
}

func (d *Driver) removeWarmSnapshotFiles(sandboxID string) {
	dir := d.sleepStateDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	prefix := sandboxID + "."
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, prefix) {
			continue
		}
		if strings.HasSuffix(name, warmSnapshotSuffix) || strings.HasSuffix(name, warmSnapshotSuffix+".tmp") {
			_ = os.Remove(filepath.Join(dir, name))
		}
	}
}

// isGuestClockProbe reports whether argv is exactly sandboxdriver.GuestClockProbeArgv.
func isGuestClockProbe(argv []string) bool {
	if len(argv) != len(sandboxdriver.GuestClockProbeArgv) {
		return false
	}
	for i, a := range sandboxdriver.GuestClockProbeArgv {
		if argv[i] != a {
			return false
		}
	}
	return true
}

// execGuestClockProbe answers exec.run of sandboxdriver.GuestClockProbeArgv from
// the sandbox's virtual guest wall clock (host clock + virtual clock offset).
func (d *Driver) execGuestClockProbe(sb *fakeSandbox, started time.Time) sandboxdriver.ExecRunResp {
	sb.mu.Lock()
	offset := sb.sleep.clockOffset
	sb.mu.Unlock()
	guestNow := d.cfg.Now().Add(offset)
	outBytes := []byte(strconv.FormatInt(guestNow.UnixNano(), 10) + "\n")
	return sandboxdriver.ExecRunResp{
		ExitCode:   0,
		StdoutB64:  base64.StdEncoding.EncodeToString(outBytes),
		StderrB64:  "",
		Truncated:  false,
		DurationMS: time.Since(started).Milliseconds(),
	}
}

func randomSuffix() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// mintSeq advances the per-sandbox sequence. A mint that is never committed
// (crash mid suspend) still burns its sequence number.
func (sb *fakeSandbox) mintSeq() (int64, string) {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	last := sb.sleep.seq
	if sb.sleep.journal != nil && sb.sleep.journal.Seq > last {
		last = sb.sleep.journal.Seq
	}
	sb.sleep.seq = last + 1
	return sb.sleep.seq, fmt.Sprintf("g%d-%s", sb.sleep.seq, randomSuffix())
}

func (sb *fakeSandbox) meta() sleepMeta {
	m := sleepMeta{
		RemoteRef:         sb.remoteRef,
		RealizedIsolation: sb.realizedIsolation,
		CreatedAt:         sb.createdAt,
		EgressProfile:     sb.egressProfile,
		PolicyRefs:        cloneNonNilStrings(sb.effectivePolicyRefs),
		DelegateCreds:     sb.delegateEgressCredentials,
		Labels:            map[string]string{},
		Env:               map[string]string{},
	}
	for k, v := range sb.labels {
		m.Labels[k] = v
	}
	for k, v := range sb.env {
		m.Env[k] = v
	}
	return m
}

func dirSize(root string) int64 {
	var n int64
	_ = filepath.WalkDir(root, func(_ string, de fs.DirEntry, err error) error {
		if err != nil || de.IsDir() {
			return nil
		}
		if info, ierr := de.Info(); ierr == nil && info.Mode().IsRegular() {
			n += info.Size()
		}
		return nil
	})
	return n
}

// held returns the held memory and disk of tier for sb.
func (d *Driver) held(sb *fakeSandbox, tier string, snapFileSize int64) (mem, disk int64) {
	switch tier {
	case sandboxdriver.SleepTierHot:
		return d.cfg.SleepMemoryBytes, 0
	case sandboxdriver.SleepTierWarm:
		disk = d.cfg.SleepMemoryBytes + dirSize(sb.baseDir)
		if disk == 0 {
			disk = snapFileSize
		}
		return 0, disk
	case sandboxdriver.SleepTierCold:
		return 0, dirSize(sb.baseDir)
	}
	return 0, 0
}

func (d *Driver) substituteTier(req string) string {
	for _, cand := range []string{sandboxdriver.SleepTierCold, sandboxdriver.SleepTierHot, sandboxdriver.SleepTierWarm} {
		if cand != req && d.servesTier(cand) {
			return cand
		}
	}
	if req == sandboxdriver.SleepTierHot {
		return sandboxdriver.SleepTierCold
	}
	return sandboxdriver.SleepTierHot
}

func appendHistory(h []string, gen string) []string {
	if gen == "" {
		return h
	}
	out := append(append([]string(nil), h...), gen)
	if len(out) > sleepHistoryMax {
		out = out[len(out)-sleepHistoryMax:]
	}
	return out
}

// olderGeneration returns a generation earlier than j's, for stale_generation.
func olderGeneration(j *sleepJournal) string {
	if j != nil && len(j.History) > 0 {
		return j.History[len(j.History)-1]
	}
	return sleepStaleGenerationFloor
}

func sleepWait(ctx context.Context, dur time.Duration) error {
	if dur <= 0 {
		return nil
	}
	t := time.NewTimer(dur)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (d *Driver) notifierFor(sb *fakeSandbox) sandboxdriver.Notifier {
	if sb.notify != nil {
		return sb.notify
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.lastNotify
}

func (d *Driver) pushState(sb *fakeSandbox, n sandboxdriver.SandboxStateNotif) {
	if !d.cfg.SupportPushState {
		return
	}
	if nf := d.notifierFor(sb); nf != nil {
		_ = nf.NotifySandboxState(n)
	}
}

// trackExecGroup remembers the process group of an exec.run command so a hot
// suspend can freeze it and a cold suspend can kill it (including background
// children the command left behind).
func (d *Driver) trackExecGroup(sb *fakeSandbox, pgid int) {
	if !d.sleepEnabled() || pgid <= 1 {
		return
	}
	sb.mu.Lock()
	defer sb.mu.Unlock()
	if sb.sleep.tracked == nil {
		return
	}
	for p := range sb.sleep.tracked {
		if !pgidAlive(p) {
			delete(sb.sleep.tracked, p)
		}
	}
	sb.sleep.tracked[pgid] = struct{}{}
}

// --- Faults ---

// InjectSleepFault arms a one-shot sleep fault for sandboxID. Faults that act at
// resume (state_lost, state_corrupt, state_unclean*, stale_generation) fire on
// the next resume; crash_mid_suspend and stale_generation also fire on the next
// suspend. A demote fault on an already suspended sandbox starts the demotion
// immediately; otherwise it is announced shortly after the next suspend commits.
func (d *Driver) InjectSleepFault(sandboxID string, f SleepFault) error {
	if !d.sleepEnabled() {
		return errors.New("sleep tiers are not enabled")
	}
	if err := f.validate(); err != nil {
		return err
	}
	id := strings.TrimSpace(sandboxID)
	sb, destroyed, err := d.getSandbox(id)
	if err != nil {
		return err
	}
	if destroyed {
		return fmt.Errorf("%w: sandbox %q destroyed", sandboxdriver.ErrNotFound, id)
	}
	d.armFault(sb, f)
	return nil
}

// armFault records f on sb and, for faults that act on the current sealed state,
// applies it now.
func (d *Driver) armFault(sb *fakeSandbox, f SleepFault) {
	sb.sleep.opMu.Lock()
	defer sb.sleep.opMu.Unlock()
	sb.mu.Lock()
	suspended := sb.state == sandboxdriver.StateSuspended && sb.sleep.journal != nil
	sb.mu.Unlock()
	switch f.Kind {
	case SleepFaultDemote:
		if suspended {
			if d.beginDemotionLocked(sb, f) {
				d.goTracked(func() { d.finishDemotion(sb, f) })
			}
			return
		}
	case SleepFaultStateUnclean, SleepFaultStateUncleanRepairBad:
		if suspended {
			_ = d.markUncleanLocked(sb, f.Kind == SleepFaultStateUncleanRepairBad)
			return
		}
	}
	sb.mu.Lock()
	sb.sleep.pending = append(sb.sleep.pending, f)
	sb.mu.Unlock()
}

// markUncleanLocked rewrites the current journal as not cleanly sealed. The
// caller holds opMu.
func (d *Driver) markUncleanLocked(sb *fakeSandbox, repairFails bool) error {
	sb.mu.Lock()
	cur := sb.sleep.journal
	sb.mu.Unlock()
	if cur == nil {
		return nil
	}
	next := *cur
	next.Sealed = false
	next.RepairFails = repairFails
	if err := d.writeJournal(&next, false); err != nil {
		return err
	}
	sb.mu.Lock()
	sb.sleep.journal = &next
	sb.mu.Unlock()
	return nil
}

// loadFileFault moves <SleepFaultDir>/<sandbox_id>.json, if present, into the
// sandbox's pending queue and deletes it. A malformed file is deleted and
// ignored.
func (d *Driver) loadFileFault(sb *fakeSandbox) {
	if d.cfg.SleepFaultDir == "" {
		return
	}
	d.faultMu.Lock()
	defer d.faultMu.Unlock()
	p := filepath.Join(d.cfg.SleepFaultDir, sb.id+".json")
	raw, err := os.ReadFile(p)
	if err != nil {
		return
	}
	_ = os.Remove(p)
	var f SleepFault
	if json.Unmarshal(raw, &f) != nil || f.validate() != nil {
		return
	}
	sb.mu.Lock()
	sb.sleep.pending = append(sb.sleep.pending, f)
	sb.mu.Unlock()
}

// takeFault removes and returns the first pending fault whose kind is listed.
func (sb *fakeSandbox) takeFault(kinds ...string) (SleepFault, bool) {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	for i, f := range sb.sleep.pending {
		for _, k := range kinds {
			if f.Kind == k {
				sb.sleep.pending = append(sb.sleep.pending[:i:i], sb.sleep.pending[i+1:]...)
				return f, true
			}
		}
	}
	return SleepFault{}, false
}

// --- Suspend ---

func stateErr(kind error, tier, gen, detail string) error {
	return &sandboxdriver.StateError{Kind: kind, Data: sandboxdriver.StateErrorData{Tier: tier, FilesystemGenerationID: gen, Detail: detail}}
}

func suspendResp(sb *fakeSandbox, j *sleepJournal, gen string) sandboxdriver.SuspendSandboxResp {
	return sandboxdriver.SuspendSandboxResp{
		SandboxID:              sb.id,
		State:                  sandboxdriver.StateSuspended,
		Tier:                   j.Tier,
		FilesystemGenerationID: gen,
		HeldMemoryBytes:        j.HeldMemoryBytes,
		HeldDiskBytes:          j.HeldDiskBytes,
		PlacementKey:           j.Placement,
	}
}

func (d *Driver) sleepSuspend(ctx context.Context, sb *fakeSandbox, req sandboxdriver.SuspendSandboxReq) (sandboxdriver.SuspendSandboxResp, error) {
	tier, err := d.resolveSuspendTier(req.Tier)
	if err != nil {
		return sandboxdriver.SuspendSandboxResp{}, err
	}
	sb.sleep.opMu.Lock()
	defer sb.sleep.opMu.Unlock()
	d.loadFileFault(sb)

	sb.mu.Lock()
	suspended := sb.state == sandboxdriver.StateSuspended
	cur := sb.sleep.journal
	lastGen := sb.sleep.lastGen
	prevRunningSnap := sb.sleep.runningSnapFile
	sb.mu.Unlock()
	if suspended {
		return d.suspendWhileSuspended(ctx, sb, req, tier, cur)
	}
	if req.ExpectedFilesystemGenerationID != "" && !d.cfg.FaultDemoteIgnoresExpectedGeneration {
		return sandboxdriver.SuspendSandboxResp{}, stateErr(
			sandboxdriver.ErrStateLost, "", lastGen,
			fmt.Sprintf("sandbox is running, not suspended at expected generation %q", req.ExpectedFilesystemGenerationID),
		)
	}

	effective := tier
	if d.cfg.FaultSubstituteTier {
		effective = d.substituteTier(tier)
	}

	_, crash := sb.takeFault(SleepFaultCrashMidSuspend)
	var crashWarm bool
	if effective == sandboxdriver.SleepTierWarm {
		_, crashWarm = sb.takeFault(SleepFaultCrashMidWarmSuspend)
	}
	_, stale := sb.takeFault(SleepFaultStaleGeneration)
	uncleanFault, unclean := sb.takeFault(SleepFaultStateUnclean, SleepFaultStateUncleanRepairBad)
	demoFault, demote := sb.takeFault(SleepFaultDemote)

	if effective == sandboxdriver.SleepTierHot && d.cfg.SleepHotLimit > 0 && d.heldHotCount() >= d.cfg.SleepHotLimit {
		return sandboxdriver.SuspendSandboxResp{}, fmt.Errorf("%w: %d sandboxes already held hot", sandboxdriver.ErrLimitExceeded, d.cfg.SleepHotLimit)
	}
	if err := sleepWait(ctx, d.cfg.SleepSuspendLatency[effective]); err != nil {
		return sandboxdriver.SuspendSandboxResp{}, err
	}

	seq, gen := sb.mintSeq()
	if d.cfg.FaultReuseGeneration && cur != nil {
		gen = cur.Generation
	}
	var snapFile, snapSHA string
	var snapSize int64
	if effective == sandboxdriver.SleepTierWarm {
		snapFile, snapSHA, snapSize, err = d.writeWarmSnapshot(sb, gen, seq)
		if err != nil {
			return sandboxdriver.SuspendSandboxResp{}, err
		}
	}
	mem, disk := d.held(sb, effective, snapSize)
	now := d.cfg.Now().UTC()
	next := &sleepJournal{
		Version:         sleepJournalVersion,
		SandboxID:       sb.id,
		Tier:            effective,
		Generation:      gen,
		Seq:             seq,
		Placement:       sb.sleep.placement,
		Sealed:          !unclean,
		RepairFails:     unclean && uncleanFault.Kind == SleepFaultStateUncleanRepairBad,
		SnapshotFile:    snapFile,
		SnapshotSHA256:  snapSHA,
		SuspendedAt:     now,
		HeldMemoryBytes: mem,
		HeldDiskBytes:   disk,
		Meta:            sb.meta(),
	}
	if cur != nil {
		next.History = appendHistory(cur.History, cur.Generation)
	}
	// Journal first (after the warm snapshot file is fsynced), then process
	// effects: a crash before the rename leaves the previous journal (or none)
	// and a still-running sandbox.
	if err := d.writeJournal(next, crash || crashWarm); err != nil {
		// In-process crash hooks return; remove the uncommitted snapshot file.
		d.removeWarmSnapshotFile(snapFile)
		return sandboxdriver.SuspendSandboxResp{}, err
	}

	if prevRunningSnap != "" && prevRunningSnap != snapFile {
		d.removeWarmSnapshotFile(prevRunningSnap)
	}
	if cur != nil && cur.SnapshotFile != "" && cur.SnapshotFile != snapFile && cur.SnapshotFile != prevRunningSnap {
		d.removeWarmSnapshotFile(cur.SnapshotFile)
	}

	d.applySuspendEffects(sb, effective)
	sb.mu.Lock()
	sb.state = sandboxdriver.StateSuspended
	sb.sleep.journal = next
	sb.sleep.lastGen = next.Generation
	sb.sleep.suspendedAt = now
	sb.sleep.runningHeldDisk = 0
	sb.sleep.runningSnapFile = ""
	sb.mu.Unlock()
	d.pushState(sb, sandboxdriver.SandboxStateNotif{SandboxID: sb.id, State: sandboxdriver.StateSuspended, ObservedAt: time.Now().UTC()})

	answer := next.Generation
	if stale {
		answer = olderGeneration(next)
	}
	if demote {
		d.goTracked(func() { d.armedDemotion(sb, demoFault) })
	}
	return suspendResp(sb, next, answer), nil
}

// applySuspendEffects stops the sandbox's processes for the entered tier. Spawned
// proc.* processes are terminated at every tier (the existing suspend contract);
// exec.run process groups are frozen (hot and warm) or killed (cold).
func (d *Driver) applySuspendEffects(sb *fakeSandbox, tier string) {
	keepsProcs := tier == sandboxdriver.SleepTierHot || tier == sandboxdriver.SleepTierWarm
	sb.mu.Lock()
	procs := make([]*fakeProc, 0, len(sb.procs))
	for _, p := range sb.procs {
		procs = append(procs, p)
	}
	sb.procs = make(map[string]*fakeProc)
	groups := make([]int, 0, len(sb.sleep.tracked))
	for p := range sb.sleep.tracked {
		groups = append(groups, p)
	}
	if !keepsProcs {
		sb.sleep.tracked = make(map[int]struct{})
	}
	sb.mu.Unlock()
	for _, p := range procs {
		closeFakeProc(p)
	}
	var stopped []int
	for _, g := range groups {
		if keepsProcs {
			if stopPGID(g) {
				stopped = append(stopped, g)
			}
		} else {
			killPGID(g)
		}
	}
	sb.mu.Lock()
	sb.sleep.stopped = stopped
	if keepsProcs {
		live := make(map[int]struct{}, len(stopped))
		for _, g := range stopped {
			live[g] = struct{}{}
		}
		sb.sleep.tracked = live
	}
	sb.mu.Unlock()
}

// killStopped kills every frozen process group (a hot sandbox losing its hot
// state).
func (d *Driver) killStopped(sb *fakeSandbox) {
	sb.mu.Lock()
	groups := make([]int, 0, len(sb.sleep.tracked))
	for p := range sb.sleep.tracked {
		groups = append(groups, p)
	}
	sb.sleep.tracked = make(map[int]struct{})
	sb.sleep.stopped = nil
	sb.mu.Unlock()
	for _, g := range groups {
		killPGID(g)
	}
}

func (d *Driver) suspendWhileSuspended(ctx context.Context, sb *fakeSandbox, req sandboxdriver.SuspendSandboxReq, tier string, cur *sleepJournal) (sandboxdriver.SuspendSandboxResp, error) {
	if cur == nil {
		return sandboxdriver.SuspendSandboxResp{}, stateErr(sandboxdriver.ErrStateLost, "", sb.sleep.lastGen, "no sealed state for suspended sandbox")
	}
	if req.ExpectedFilesystemGenerationID != "" && !d.cfg.FaultDemoteIgnoresExpectedGeneration && cur.Generation != req.ExpectedFilesystemGenerationID {
		return sandboxdriver.SuspendSandboxResp{}, stateErr(
			sandboxdriver.ErrStateLost, cur.Tier, cur.Generation,
			fmt.Sprintf("expected generation %q does not match suspended generation %q", req.ExpectedFilesystemGenerationID, cur.Generation),
		)
	}
	if req.Tier == "" || sandboxdriver.SleepTierRank(tier) == sandboxdriver.SleepTierRank(cur.Tier) {
		return suspendResp(sb, cur, cur.Generation), nil
	}
	if sandboxdriver.SleepTierRank(tier) > sandboxdriver.SleepTierRank(cur.Tier) {
		return sandboxdriver.SuspendSandboxResp{}, fmt.Errorf("%w: sandbox is suspended at tier %q and cannot be promoted to %q",
			sandboxdriver.ErrNotSupported, cur.Tier, tier)
	}
	if !d.cfg.SleepDemoteWithoutResume {
		return sandboxdriver.SuspendSandboxResp{}, fmt.Errorf("%w: demote_without_resume is not enabled", sandboxdriver.ErrNotSupported)
	}
	sb.mu.Lock()
	busy := sb.sleep.demo != nil
	sb.mu.Unlock()
	if busy {
		return sandboxdriver.SuspendSandboxResp{}, fmt.Errorf("%w: a demotion is already in progress", sandboxdriver.ErrNotSupported)
	}
	if err := sleepWait(ctx, d.cfg.SleepSuspendLatency[tier]); err != nil {
		return sandboxdriver.SuspendSandboxResp{}, err
	}
	next, err := d.commitDemotionLocked(sb, cur, tier)
	if err != nil {
		return sandboxdriver.SuspendSandboxResp{}, err
	}
	return suspendResp(sb, next, next.Generation), nil
}

// commitDemotionLocked lowers a sealed sandbox to target: it applies the tier's
// process effects, mints a new generation and swaps the journal. The caller
// holds opMu.
func (d *Driver) commitDemotionLocked(sb *fakeSandbox, cur *sleepJournal, target string) (*sleepJournal, error) {
	seq, gen := sb.mintSeq()
	if d.cfg.FaultReuseGeneration {
		gen = cur.Generation
	}
	var snapFile, snapSHA string
	var snapSize int64
	if target == sandboxdriver.SleepTierWarm {
		var err error
		snapFile, snapSHA, snapSize, err = d.writeWarmSnapshot(sb, gen, seq)
		if err != nil {
			return nil, err
		}
	}
	mem, disk := d.held(sb, target, snapSize)
	next := *cur
	next.Tier = target
	next.Generation = gen
	next.Seq = seq
	next.Consumed = false
	next.SnapshotFile = snapFile
	next.SnapshotSHA256 = snapSHA
	next.History = appendHistory(cur.History, cur.Generation)
	next.HeldMemoryBytes = mem
	next.HeldDiskBytes = disk
	if err := d.writeJournal(&next, false); err != nil {
		d.removeWarmSnapshotFile(snapFile)
		return nil, err
	}
	if cur.SnapshotFile != "" && cur.SnapshotFile != snapFile {
		d.removeWarmSnapshotFile(cur.SnapshotFile)
	}
	if target == sandboxdriver.SleepTierCold && (cur.Tier == sandboxdriver.SleepTierHot || cur.Tier == sandboxdriver.SleepTierWarm) {
		d.killStopped(sb)
	}
	sb.mu.Lock()
	sb.sleep.journal = &next
	sb.sleep.lastGen = next.Generation
	sb.mu.Unlock()
	return &next, nil
}

// --- Demotion ---

func (d *Driver) armedDemotion(sb *fakeSandbox, f SleepFault) {
	select {
	case <-time.After(sleepArmedDemoteDelay):
	case <-sb.sleep.stop:
		return
	case <-d.baseCtx.Done():
		return
	}
	sb.sleep.opMu.Lock()
	ok := d.beginDemotionLocked(sb, f)
	sb.sleep.opMu.Unlock()
	if ok {
		d.finishDemotion(sb, f)
	}
}

// goTracked runs fn on a goroutine that Close waits for. It does nothing once
// the driver is closed.
func (d *Driver) goTracked(fn func()) {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	d.wg.Add(1)
	d.mu.Unlock()
	go func() {
		defer d.wg.Done()
		fn()
	}()
}

// beginDemotionLocked registers an in-progress demotion and announces it. It
// reports whether a demotion started; preconditions that do not hold ignore the
// fault. The caller holds opMu.
func (d *Driver) beginDemotionLocked(sb *fakeSandbox, f SleepFault) bool {
	if !d.servesTier(f.ToTier) {
		return false
	}
	sb.mu.Lock()
	j := sb.sleep.journal
	if d.isClosed() || sb.state != sandboxdriver.StateSuspended || j == nil || sb.sleep.demo != nil ||
		sandboxdriver.SleepTierRank(f.ToTier) >= sandboxdriver.SleepTierRank(j.Tier) {
		sb.mu.Unlock()
		return false
	}
	reason := f.Reason
	if reason == "" {
		reason = sandboxdriver.DemotionReasonMemoryPressure
	}
	demo := &demotionState{target: f.ToTier, reason: reason, started: time.Now().UTC(), done: make(chan struct{})}
	sb.sleep.demo = demo
	sb.mu.Unlock()
	d.pushState(sb, sandboxdriver.SandboxStateNotif{
		SandboxID:              sb.id,
		State:                  sandboxdriver.StateSuspended,
		ObservedAt:             time.Now().UTC(),
		SleepTier:              j.Tier,
		FilesystemGenerationID: j.Generation,
		Reason:                 reason,
		PlacementKey:           j.Placement,
		HeldMemoryBytes:        j.HeldMemoryBytes,
		HeldDiskBytes:          j.HeldDiskBytes,
		DemotionState:          sandboxdriver.DemotionStateInProgress,
		DemotionTargetTier:     demo.target,
		DemotionStartedAt:      demo.started,
	})
	return true
}

func (d *Driver) isClosed() bool {
	select {
	case <-d.baseCtx.Done():
		return true
	default:
		return false
	}
}

// finishDemotion waits out the simulated data movement, then commits.
func (d *Driver) finishDemotion(sb *fakeSandbox, f SleepFault) {
	sb.mu.Lock()
	demo := sb.sleep.demo
	sb.mu.Unlock()
	if demo == nil {
		return
	}
	defer func() {
		sb.mu.Lock()
		if sb.sleep.demo == demo {
			sb.sleep.demo = nil
		}
		sb.mu.Unlock()
		close(demo.done)
	}()
	for _, wait := range []time.Duration{f.Duration, d.cfg.SleepSuspendLatency[demo.target]} {
		if wait <= 0 {
			continue
		}
		t := time.NewTimer(wait)
		select {
		case <-t.C:
		case <-sb.sleep.stop:
			t.Stop()
			return
		case <-d.baseCtx.Done():
			t.Stop()
			return
		}
	}
	sb.sleep.opMu.Lock()
	defer sb.sleep.opMu.Unlock()
	select {
	case <-sb.sleep.stop:
		return
	default:
	}
	sb.mu.Lock()
	cur := sb.sleep.journal
	ok := sb.state == sandboxdriver.StateSuspended && cur != nil
	sb.mu.Unlock()
	if !ok {
		return
	}
	next, err := d.commitDemotionLocked(sb, cur, demo.target)
	if err != nil {
		return
	}
	d.pushState(sb, sandboxdriver.SandboxStateNotif{
		SandboxID:              sb.id,
		State:                  sandboxdriver.StateSuspended,
		ObservedAt:             time.Now().UTC(),
		SleepTier:              next.Tier,
		FilesystemGenerationID: next.Generation,
		Reason:                 demo.reason,
		PlacementKey:           next.Placement,
		HeldMemoryBytes:        next.HeldMemoryBytes,
		HeldDiskBytes:          next.HeldDiskBytes,
		DemotionState:          sandboxdriver.DemotionStateCommitted,
		DemotionTargetTier:     next.Tier,
		DemotionStartedAt:      demo.started,
	})
}

// --- Resume ---

func (d *Driver) sleepResume(ctx context.Context, sb *fakeSandbox, req sandboxdriver.ResumeSandboxReq) (sandboxdriver.ResumeSandboxResp, error) {
	// A resume during an in-progress demotion waits for the commit or is refused,
	// by policy. It must not hold opMu while waiting: the commit needs it.
	sb.mu.Lock()
	demo := sb.sleep.demo
	sb.mu.Unlock()
	if demo != nil {
		if d.cfg.SleepDemoteResumePolicy == SleepDemoteResumeLost {
			sb.mu.Lock()
			j := sb.sleep.journal
			sb.mu.Unlock()
			tier, gen := "", sb.sleep.lastGen
			if j != nil {
				tier, gen = j.Tier, j.Generation
			}
			return sandboxdriver.ResumeSandboxResp{}, stateErr(sandboxdriver.ErrStateLost, tier, gen, "demotion in progress")
		}
		select {
		case <-demo.done:
		case <-ctx.Done():
			return sandboxdriver.ResumeSandboxResp{}, ctx.Err()
		}
	}

	sb.sleep.opMu.Lock()
	defer sb.sleep.opMu.Unlock()
	d.loadFileFault(sb)

	sb.mu.Lock()
	st := sb.state
	j := sb.sleep.journal
	lastGen := sb.sleep.lastGen
	sb.mu.Unlock()
	if st != sandboxdriver.StateSuspended {
		if j != nil && j.Tier == sandboxdriver.SleepTierWarm {
			// Single use (G7): decide from the persisted journal record alone,
			// never from whether the simulated snapshot file is still on disk.
			diskJ := j
			if rj, rerr := d.readJournal(sb.id); rerr == nil && rj != nil {
				diskJ = rj
			}
			if d.cfg.FaultWarmMultiRestore {
				if req.ExpectedFilesystemGenerationID == "" || req.ExpectedFilesystemGenerationID == diskJ.Generation {
					return d.resumeResp(sb, diskJ.Tier, diskJ.Generation, diskJ.Placement, false), nil
				}
				return d.lostResume(sb, diskJ.Tier, diskJ.Generation, req,
					fmt.Sprintf("expected generation %s, sealed generation %s", req.ExpectedFilesystemGenerationID, diskJ.Generation))
			}
			if diskJ.Consumed {
				return sandboxdriver.ResumeSandboxResp{}, stateErr(sandboxdriver.ErrStateLost, diskJ.Tier, diskJ.Generation, "warm generation already consumed")
			}
		}
		return sandboxdriver.ResumeSandboxResp{SandboxID: sb.id, State: sandboxdriver.StateRunning}, nil
	}

	if j != nil && j.Tier == sandboxdriver.SleepTierWarm {
		// Single use (G7) when suspended/restarted from a consumed journal record.
		diskJ := j
		if rj, rerr := d.readJournal(sb.id); rerr == nil && rj != nil {
			diskJ = rj
		}
		if diskJ.Consumed && !d.cfg.FaultWarmMultiRestore {
			return sandboxdriver.ResumeSandboxResp{}, stateErr(sandboxdriver.ErrStateLost, diskJ.Tier, diskJ.Generation, "warm generation already consumed")
		}
	}

	_, lost := sb.takeFault(SleepFaultStateLost)
	_, warmNodeLoss := sb.takeFault(SleepFaultWarmNodePowerOff)
	_, corrupt := sb.takeFault(SleepFaultStateCorrupt)
	_, warmChecksum := sb.takeFault(SleepFaultWarmSnapshotChecksum)
	uncleanFault, unclean := sb.takeFault(SleepFaultStateUnclean, SleepFaultStateUncleanRepairBad)
	_, stale := sb.takeFault(SleepFaultStaleGeneration)
	_, warmClockLie := sb.takeFault(SleepFaultWarmClockNotStepped)
	_, egressDrift := sb.takeFault(SleepFaultEgressMismatchAfterResume)
	_, omitEgress := sb.takeFault(SleepFaultOmitEgressAfterResume)

	if lost && j != nil {
		d.killStopped(sb)
		d.removeWarmSnapshotFiles(sb.id)
		d.removeJournalFiles(sb.id)
		sb.mu.Lock()
		sb.sleep.journal = nil
		sb.sleep.runningHeldDisk = 0
		sb.sleep.runningSnapFile = ""
		sb.mu.Unlock()
		return d.lostResume(sb, j.Tier, j.Generation, req, "state lost (injected)")
	}
	if j == nil {
		return d.lostResume(sb, "", lastGen, req, "no sealed state for sandbox")
	}
	if warmNodeLoss && j.Tier == sandboxdriver.SleepTierWarm {
		if req.ExpectedFilesystemGenerationID != "" && req.ExpectedFilesystemGenerationID != j.Generation {
			return d.lostResume(sb, j.Tier, j.Generation, req,
				fmt.Sprintf("expected generation %s, sealed generation %s", req.ExpectedFilesystemGenerationID, j.Generation))
		}
		if d.cfg.SleepWarmNodeLoss == SleepWarmNodeLossAnnounceCold && d.servesTier(sandboxdriver.SleepTierCold) {
			next, err := d.commitDemotionLocked(sb, j, sandboxdriver.SleepTierCold)
			if err != nil {
				return sandboxdriver.ResumeSandboxResp{}, err
			}
			d.pushState(sb, sandboxdriver.SandboxStateNotif{
				SandboxID:              sb.id,
				State:                  sandboxdriver.StateSuspended,
				ObservedAt:             d.cfg.Now().UTC(),
				SleepTier:              next.Tier,
				FilesystemGenerationID: next.Generation,
				Reason:                 sandboxdriver.DemotionReasonNodeDrain,
				PlacementKey:           next.Placement,
				HeldMemoryBytes:        next.HeldMemoryBytes,
				HeldDiskBytes:          next.HeldDiskBytes,
				DemotionState:          sandboxdriver.DemotionStateCommitted,
				DemotionTargetTier:     next.Tier,
			})
			if err := sleepWait(ctx, d.cfg.SleepResumeLatency[sandboxdriver.SleepTierCold]); err != nil {
				return sandboxdriver.ResumeSandboxResp{}, err
			}
			sb.mu.Lock()
			sb.state = sandboxdriver.StateRunning
			sb.sleep.clockOffset = 0
			sb.sleep.suspendedAt = time.Time{}
			sb.sleep.runningHeldDisk = 0
			sb.sleep.runningSnapFile = ""
			if egressDrift {
				sb.effectivePolicyRefs = []string{"tampered-policy@999"}
			}
			if omitEgress {
				sb.omitEgressOnStatus = true
			}
			sb.mu.Unlock()
			d.pushState(sb, sandboxdriver.SandboxStateNotif{SandboxID: sb.id, State: sandboxdriver.StateRunning, ObservedAt: d.cfg.Now().UTC()})
			return d.resumeResp(sb, sandboxdriver.SleepTierCold, next.Generation, next.Placement, false), nil
		}
		d.killStopped(sb)
		d.removeWarmSnapshotFile(j.SnapshotFile)
		d.removeJournalFiles(sb.id)
		sb.mu.Lock()
		sb.sleep.journal = nil
		sb.sleep.runningHeldDisk = 0
		sb.sleep.runningSnapFile = ""
		sb.mu.Unlock()
		return d.lostResume(sb, j.Tier, j.Generation, req, "warm node power off: node-local snapshot lost")
	}
	if corrupt && !j.Corrupt {
		c := *j
		c.Corrupt = true
		if err := d.writeJournal(&c, false); err == nil {
			j = &c
			sb.mu.Lock()
			sb.sleep.journal = j
			sb.mu.Unlock()
		}
	}
	if warmChecksum && j.Tier == sandboxdriver.SleepTierWarm {
		_ = d.corruptWarmSnapshotFile(j)
	}
	if j.Corrupt {
		return sandboxdriver.ResumeSandboxResp{}, stateErr(sandboxdriver.ErrStateCorrupt, j.Tier, j.Generation, "sealed state failed integrity check")
	}
	if unclean && j.Sealed {
		if err := d.markUncleanLocked(sb, uncleanFault.Kind == SleepFaultStateUncleanRepairBad); err != nil {
			return sandboxdriver.ResumeSandboxResp{}, err
		}
		sb.mu.Lock()
		j = sb.sleep.journal
		sb.mu.Unlock()
	}
	if req.ExpectedFilesystemGenerationID != "" && req.ExpectedFilesystemGenerationID != j.Generation {
		return d.lostResume(sb, j.Tier, j.Generation, req,
			fmt.Sprintf("expected generation %s, sealed generation %s", req.ExpectedFilesystemGenerationID, j.Generation))
	}

	if !j.Sealed {
		allowed := (req.AllowFSCKRecovery && d.cfg.SleepFSCKRecovery) || d.cfg.FaultRepairWithoutOptIn
		if !allowed {
			return sandboxdriver.ResumeSandboxResp{}, stateErr(sandboxdriver.ErrStateUnclean, j.Tier, j.Generation, "filesystem not cleanly sealed; repair requires allow_fsck_recovery")
		}
		if j.RepairFails {
			return sandboxdriver.ResumeSandboxResp{}, stateErr(sandboxdriver.ErrStateCorrupt, j.Tier, j.Generation, "repair failed")
		}
		if egressDrift || omitEgress {
			sb.mu.Lock()
			if egressDrift {
				sb.effectivePolicyRefs = []string{"tampered-policy@999"}
			}
			if omitEgress {
				sb.omitEgressOnStatus = true
			}
			sb.mu.Unlock()
		}
		return d.repairResume(ctx, sb, j)
	}

	if j.Tier == sandboxdriver.SleepTierWarm {
		missing, badChecksum, verr := d.verifyWarmSnapshot(j)
		if verr != nil {
			return sandboxdriver.ResumeSandboxResp{}, verr
		}
		if missing {
			d.killStopped(sb)
			d.removeJournalFiles(sb.id)
			sb.mu.Lock()
			sb.sleep.journal = nil
			sb.sleep.runningHeldDisk = 0
			sb.sleep.runningSnapFile = ""
			sb.mu.Unlock()
			return d.lostResume(sb, j.Tier, j.Generation, req, "warm snapshot file missing")
		}
		if badChecksum {
			return sandboxdriver.ResumeSandboxResp{}, stateErr(sandboxdriver.ErrStateCorrupt, j.Tier, j.Generation, "warm snapshot checksum mismatch")
		}
	}

	if err := sleepWait(ctx, d.cfg.SleepResumeLatency[j.Tier]); err != nil {
		return sandboxdriver.ResumeSandboxResp{}, err
	}

	consumedJ := *j
	if j.Tier == sandboxdriver.SleepTierWarm && !d.cfg.FaultWarmMultiRestore {
		consumedJ.Consumed = true
		if err := d.writeJournal(&consumedJ, false); err != nil {
			return sandboxdriver.ResumeSandboxResp{}, err
		}
	}

	d.applyResumeEffects(sb, j.Tier)
	sb.mu.Lock()
	elapsed := d.cfg.SleepSimulatedElapsed
	susAt := sb.sleep.suspendedAt
	if susAt.IsZero() {
		susAt = j.SuspendedAt
	}
	if !susAt.IsZero() {
		if real := d.cfg.Now().Sub(susAt); real > 0 {
			elapsed += real
		}
	}
	switch {
	case j.Tier == sandboxdriver.SleepTierWarm && warmClockLie:
		sb.sleep.clockOffset = warmClockNotSteppedOffset
	case d.cfg.FaultSkipClockStep && (j.Tier == sandboxdriver.SleepTierWarm || j.Tier == sandboxdriver.SleepTierHot):
		sb.sleep.clockOffset -= elapsed
	default:
		sb.sleep.clockOffset = 0
	}
	sb.sleep.suspendedAt = time.Time{}
	sb.state = sandboxdriver.StateRunning
	if j.Tier == sandboxdriver.SleepTierWarm {
		sb.sleep.journal = &consumedJ
		sb.sleep.runningHeldDisk = consumedJ.HeldDiskBytes
		sb.sleep.runningSnapFile = consumedJ.SnapshotFile
	} else {
		sb.sleep.runningHeldDisk = 0
		sb.sleep.runningSnapFile = ""
	}
	if egressDrift {
		sb.effectivePolicyRefs = []string{"tampered-policy@999"}
	}
	if omitEgress {
		sb.omitEgressOnStatus = true
	}
	sb.mu.Unlock()
	d.pushState(sb, sandboxdriver.SandboxStateNotif{SandboxID: sb.id, State: sandboxdriver.StateRunning, ObservedAt: time.Now().UTC()})
	gen := j.Generation
	if stale {
		gen = olderGeneration(j)
	}
	return d.resumeResp(sb, j.Tier, gen, j.Placement, false), nil
}

func (d *Driver) resumeResp(sb *fakeSandbox, tier, gen, placement string, recovered bool) sandboxdriver.ResumeSandboxResp {
	resp := sandboxdriver.ResumeSandboxResp{
		SandboxID:                    sb.id,
		State:                        sandboxdriver.StateRunning,
		ResumedFromTier:              tier,
		FilesystemGenerationID:       gen,
		RecoveredFromUncleanShutdown: recovered,
		PlacementKey:                 placement,
	}
	if d.cfg.SleepClockResync {
		synced, skew := true, int64(0)
		resp.ClockResynced = &synced
		resp.ClockResidualSkewUs = &skew
	}
	return resp
}

func (d *Driver) applyResumeEffects(sb *fakeSandbox, tier string) {
	if tier != sandboxdriver.SleepTierHot && tier != sandboxdriver.SleepTierWarm {
		return
	}
	sb.mu.Lock()
	groups := sb.sleep.stopped
	sb.sleep.stopped = nil
	sb.mu.Unlock()
	for _, g := range groups {
		contPGID(g)
	}
}

// lostResume answers a resume whose sealed state is gone or does not match. The
// fault-silent-fresh-sandbox mutation answers running with an empty sandbox
// instead of STATE_LOST.
func (d *Driver) lostResume(sb *fakeSandbox, tier, gen string, req sandboxdriver.ResumeSandboxReq, detail string) (sandboxdriver.ResumeSandboxResp, error) {
	if !d.cfg.FaultSilentFreshSandbox {
		return sandboxdriver.ResumeSandboxResp{}, stateErr(sandboxdriver.ErrStateLost, tier, gen, detail)
	}
	d.killStopped(sb)
	for _, dir := range []string{sb.workDir, sb.homeDir, sb.tmpDir} {
		_ = os.RemoveAll(dir)
		_ = os.MkdirAll(dir, 0o700)
	}
	d.removeJournalFiles(sb.id)
	d.removeWarmSnapshotFiles(sb.id)
	if tier == "" {
		tier = sandboxdriver.SleepTierCold
	}
	if gen == "" {
		gen = req.ExpectedFilesystemGenerationID
	}
	if req.ExpectedFilesystemGenerationID != "" {
		gen = req.ExpectedFilesystemGenerationID
	}
	sb.mu.Lock()
	sb.state = sandboxdriver.StateRunning
	sb.sleep.journal = nil
	sb.sleep.clockOffset = 0
	sb.sleep.suspendedAt = time.Time{}
	sb.sleep.runningHeldDisk = 0
	sb.sleep.runningSnapFile = ""
	sb.mu.Unlock()
	d.pushState(sb, sandboxdriver.SandboxStateNotif{SandboxID: sb.id, State: sandboxdriver.StateRunning, ObservedAt: time.Now().UTC()})
	return d.resumeResp(sb, tier, gen, sb.sleep.placement, false), nil
}

// repairResume simulates the fsck repair: the sandbox boots from disk (tier
// cold) under a new generation, and the journal is re-sealed.
func (d *Driver) repairResume(ctx context.Context, sb *fakeSandbox, j *sleepJournal) (sandboxdriver.ResumeSandboxResp, error) {
	if err := sleepWait(ctx, d.cfg.SleepResumeLatency[sandboxdriver.SleepTierCold]); err != nil {
		return sandboxdriver.ResumeSandboxResp{}, err
	}
	seq, gen := sb.mintSeq()
	next := *j
	next.Tier = sandboxdriver.SleepTierCold
	next.Generation = gen
	next.Seq = seq
	next.Sealed = true
	next.Consumed = false
	next.RepairFails = false
	next.SnapshotFile = ""
	next.SnapshotSHA256 = ""
	next.History = appendHistory(j.History, j.Generation)
	next.HeldMemoryBytes = 0
	next.HeldDiskBytes = dirSize(sb.baseDir)
	if err := d.writeJournal(&next, false); err != nil {
		return sandboxdriver.ResumeSandboxResp{}, err
	}
	d.removeWarmSnapshotFile(j.SnapshotFile)
	d.killStopped(sb)
	sb.mu.Lock()
	sb.state = sandboxdriver.StateRunning
	sb.sleep.journal = &next
	sb.sleep.lastGen = gen
	sb.sleep.clockOffset = 0
	sb.sleep.suspendedAt = time.Time{}
	sb.sleep.runningHeldDisk = 0
	sb.sleep.runningSnapFile = ""
	sb.mu.Unlock()
	d.pushState(sb, sandboxdriver.SandboxStateNotif{SandboxID: sb.id, State: sandboxdriver.StateRunning, ObservedAt: time.Now().UTC()})
	return d.resumeResp(sb, sandboxdriver.SleepTierCold, gen, next.Placement, true), nil
}

// --- Status and list views ---

type sleepView struct {
	tier, generation, placement, demoState, demoTarget string
	mem, disk                                          int64
	demoStarted                                        time.Time
}

// sleepViewOf reports the optional sleep fields of sb. It is the zero value when
// sleep tiers are disabled. For a running sandbox after a clean warm resume,
// held_disk_bytes stays non-zero until the next suspend or destroy because the
// simulated copy-on-write snapshot file remains kept.
func (d *Driver) sleepViewOf(sb *fakeSandbox) sleepView {
	if !d.sleepEnabled() {
		return sleepView{}
	}
	sb.mu.Lock()
	defer sb.mu.Unlock()
	v := sleepView{placement: sb.sleep.placement}
	if sb.state != sandboxdriver.StateSuspended || sb.sleep.journal == nil {
		if sb.state == sandboxdriver.StateRunning {
			v.disk = sb.sleep.runningHeldDisk
		}
		return v
	}
	j := sb.sleep.journal
	v.tier, v.generation, v.placement = j.Tier, j.Generation, j.Placement
	v.mem, v.disk = j.HeldMemoryBytes, j.HeldDiskBytes
	if demo := sb.sleep.demo; demo != nil {
		v.demoState = sandboxdriver.DemotionStateInProgress
		v.demoTarget = demo.target
		v.demoStarted = demo.started
	}
	return v
}

// --- Restart recovery ---

// loadSleepJournals re-creates suspended sandboxes from journals left by an
// earlier fake process. A hot journal cannot survive a driver restart (its
// frozen processes are gone from this process's point of view), so it is
// rewritten as cold under a new generation. A warm journal keeps its sealed
// snapshot and consumed record across restart; unreferenced warm snapshots
// (for example from crash_mid_warm_suspend) are cleaned up.
func (d *Driver) loadSleepJournals() error {
	dir := d.sleepStateDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	keptSnaps := make(map[string]bool)
	for _, e := range entries {
		name := e.Name()
		if strings.HasSuffix(name, sleepJournalSuffix+".tmp") || strings.HasSuffix(name, warmSnapshotSuffix+".tmp") {
			_ = os.Remove(filepath.Join(dir, name))
			continue
		}
		if e.IsDir() || !strings.HasSuffix(name, sleepJournalSuffix) {
			continue
		}
		raw, rerr := os.ReadFile(filepath.Join(dir, name))
		if rerr != nil {
			continue
		}
		var j sleepJournal
		if json.Unmarshal(raw, &j) != nil || j.Version != sleepJournalVersion ||
			j.SandboxID+sleepJournalSuffix != name || !sandboxdriver.IsValidSleepTier(j.Tier) {
			continue
		}
		baseDir := filepath.Join(d.rootDir, j.SandboxID)
		if _, serr := os.Stat(filepath.Join(baseDir, "workspace")); serr != nil {
			_ = os.Remove(filepath.Join(dir, name))
			continue
		}
		sb := &fakeSandbox{
			id:                        j.SandboxID,
			remoteRef:                 j.Meta.RemoteRef,
			realizedIsolation:         j.Meta.RealizedIsolation,
			egressProfile:             j.Meta.EgressProfile,
			effectivePolicyRefs:       cloneNonNilStrings(j.Meta.PolicyRefs),
			delegateEgressCredentials: j.Meta.DelegateCreds,
			baseDir:                   baseDir,
			workDir:                   filepath.Join(baseDir, "workspace"),
			homeDir:                   filepath.Join(baseDir, "home"),
			tmpDir:                    filepath.Join(baseDir, "tmp"),
			env:                       j.Meta.Env,
			labels:                    j.Meta.Labels,
			createdAt:                 j.Meta.CreatedAt,
			state:                     sandboxdriver.StateSuspended,
			ptys:                      make(map[string]*fakePTY),
			streams:                   make(map[string]*fakePTY),
			procs:                     make(map[string]*fakeProc),
		}
		sb.sleep.init()
		if sb.env == nil {
			sb.env = map[string]string{}
		}
		if sb.labels == nil {
			sb.labels = map[string]string{}
		}
		sb.sleep.placement = j.Placement
		sb.sleep.suspendedAt = j.SuspendedAt
		if j.Tier == sandboxdriver.SleepTierHot || !d.servesTier(j.Tier) {
			oldSnap := j.SnapshotFile
			j.Seq++
			j.History = appendHistory(j.History, j.Generation)
			j.Generation = fmt.Sprintf("g%d-%s", j.Seq, randomSuffix())
			j.Tier = sandboxdriver.SleepTierCold
			j.Consumed = false
			j.SnapshotFile = ""
			j.SnapshotSHA256 = ""
			j.HeldMemoryBytes = 0
			j.HeldDiskBytes = dirSize(baseDir)
			if werr := d.writeJournal(&j, false); werr != nil {
				continue
			}
			d.removeWarmSnapshotFile(oldSnap)
		} else if j.SnapshotFile != "" {
			keptSnaps[j.SnapshotFile] = true
		}
		jj := j
		sb.sleep.journal = &jj
		sb.sleep.seq = jj.Seq
		sb.sleep.lastGen = jj.Generation
		d.sandboxes[sb.id] = sb
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, warmSnapshotSuffix) {
			continue
		}
		if !keptSnaps[name] {
			_ = os.Remove(filepath.Join(dir, name))
		}
	}
	return nil
}

// parseSleepLatencies parses "hot=2ms,cold=300ms". An empty string yields nil.
func parseSleepLatencies(raw string) (map[string]time.Duration, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	out := map[string]time.Duration{}
	for _, part := range strings.Split(raw, ",") {
		tier, val, ok := strings.Cut(strings.TrimSpace(part), "=")
		tier = strings.TrimSpace(tier)
		if !ok || !sandboxdriver.IsValidSleepTier(tier) {
			return nil, fmt.Errorf("entry %q must be <tier>=<duration> with tier hot, warm or cold", part)
		}
		dur, err := time.ParseDuration(strings.TrimSpace(val))
		if err != nil {
			return nil, fmt.Errorf("entry %q: %w", part, err)
		}
		if _, dup := out[tier]; dup {
			return nil, fmt.Errorf("duplicate tier %q", tier)
		}
		out[tier] = dur
	}
	return out, nil
}

// heldHotCount counts the sandboxes currently suspended and held at the hot tier.
func (d *Driver) heldHotCount() int {
	d.mu.Lock()
	all := make([]*fakeSandbox, 0, len(d.sandboxes))
	for _, sb := range d.sandboxes {
		all = append(all, sb)
	}
	d.mu.Unlock()
	n := 0
	for _, sb := range all {
		sb.mu.Lock()
		if sb.state == sandboxdriver.StateSuspended && sb.sleep.journal != nil && sb.sleep.journal.Tier == sandboxdriver.SleepTierHot {
			n++
		}
		sb.mu.Unlock()
	}
	return n
}
