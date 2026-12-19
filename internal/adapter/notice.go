package adapter

import (
	"fmt"
	"regexp"
	"strings"
)

// Control-plane notices are system-authored context (sandbox recreated, session rolled over)
// that must never be presented as, or merged into, the user's own text.
//
// Toward the model a notice is wrapped in a delimited <yoke-notice kind="..."> block. Where
// the harness input protocol supports multiple content blocks it is sent as its own block;
// otherwise it is a clearly delimited prefix of the single prompt string.
const (
	// NoticeSenderControlPlane is the InboxMessage.SenderID of control-plane notices.
	NoticeSenderControlPlane = "control_plane"

	// MessageKindEnvironmentNotice marks a sandbox/environment context notice (wake).
	MessageKindEnvironmentNotice = "environment_notice"
	// MessageKindRolloverNotice marks the untrusted rollover seed injected after a session rollover.
	MessageKindRolloverNotice = "rollover_notice"

	// NoticeSubkindWake is the <yoke-notice kind="wake"> subkind (sandbox recreated from snapshot).
	NoticeSubkindWake = "wake"
	// NoticeSubkindRollover is the <yoke-notice kind="rollover"> subkind.
	NoticeSubkindRollover = "rollover"

	// NoticeTierCold is the wake tier for a sandbox recreated from a workspace snapshot.
	NoticeTierCold = "cold"

	noticeTag = "yoke-notice"
)

// NoticeMeta carries the structured fields of a control-plane notice so consumers never
// have to parse the prose.
type NoticeMeta struct {
	Subkind          string   `json:"subkind"`
	Tier             string   `json:"tier,omitempty"`
	WakePath         string   `json:"wake_path,omitempty"`
	FallbackReason   string   `json:"fallback_reason,omitempty"`
	SnapshotRestored bool     `json:"snapshot_restored"`
	SetupRan         bool     `json:"setup_ran"`
	IgnoredDirs      []string `json:"ignored_dirs,omitempty"`
}

// IsNotice reports whether m is a control-plane notice rather than user/peer text.
func (m InboxMessage) IsNotice() bool {
	return m.Kind == MessageKindEnvironmentNotice || m.Kind == MessageKindRolloverNotice
}

// NoticeSubkind returns the delimited-block kind attribute for m.
func (m InboxMessage) NoticeSubkind() string {
	if m.Notice != nil && strings.TrimSpace(m.Notice.Subkind) != "" {
		return m.Notice.Subkind
	}
	if m.Kind == MessageKindRolloverNotice {
		return NoticeSubkindRollover
	}
	return NoticeSubkindWake
}

var noticeTagRE = regexp.MustCompile(`(?i)<(\s*/?\s*)yoke-notice`)

// NeutralizeNoticeTags escapes every opening or closing notice tag (any case, optional
// whitespace) so untrusted text can neither forge a control-plane notice toward the model nor
// be hidden from humans by StripNoticeBlocks. Only blocks yoke itself emits stay real.
func NeutralizeNoticeTags(s string) string {
	if !strings.Contains(strings.ToLower(s), "yoke-notice") {
		return s
	}
	return noticeTagRE.ReplaceAllString(s, "&lt;${1}yoke-notice")
}

// RenderNoticeBlock wraps body in the model-facing delimited notice block. Any literal
// notice tag inside body is neutralized so a notice can never be closed early or forged.
func RenderNoticeBlock(subkind, body string) string {
	sk := sanitizeNoticeAttr(subkind)
	return fmt.Sprintf("<%s kind=%q>\n%s\n</%s>", noticeTag, sk, NeutralizeNoticeTags(strings.TrimSpace(body)), noticeTag)
}

func sanitizeNoticeAttr(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "notice"
	}
	return b.String()
}

var (
	noticeBlockRE    = regexp.MustCompile(`(?is)<yoke-notice\b[^>]*>.*?</yoke-notice>[ \t]*\n*`)
	noticeDanglingRE = regexp.MustCompile(`(?is)<yoke-notice\b[^>]*>.*$`)
)

// StripNoticeBlocks removes every delimited <yoke-notice ...>...</yoke-notice> block (and an
// unterminated trailing one) from s so a notice never leaks into a user-facing bubble.
func StripNoticeBlocks(s string) string {
	if !strings.Contains(strings.ToLower(s), "<"+noticeTag) {
		return s
	}
	s = noticeBlockRE.ReplaceAllString(s, "")
	s = noticeDanglingRE.ReplaceAllString(s, "")
	return strings.TrimSpace(s)
}

// PromptBlocks returns the ordered text content blocks for one turn: each control-plane
// notice as its own delimited block (first), then the coalesced user/peer text as a single
// trailing block. Notices are not numbered; user messages keep the "[n] " numbering only
// when more than one is present.
func PromptBlocks(req RunTaskReq) []string {
	var blocks []string
	var user []string
	if strings.TrimSpace(req.Prompt) != "" {
		user = append(user, NeutralizeNoticeTags(req.Prompt))
	}
	var msgs []string
	for _, msg := range req.InboxBatch {
		if strings.TrimSpace(msg.Body) == "" {
			continue
		}
		if msg.IsNotice() {
			blocks = append(blocks, RenderNoticeBlock(msg.NoticeSubkind(), msg.Body))
			continue
		}
		msgs = append(msgs, NeutralizeNoticeTags(msg.Body))
	}
	switch {
	case len(msgs) == 1 && len(user) == 0:
		user = append(user, msgs[0])
	default:
		for i, b := range msgs {
			user = append(user, fmt.Sprintf("[%d] %s", i+1, b))
		}
	}
	if len(user) > 0 {
		blocks = append(blocks, strings.Join(user, "\n"))
	}
	return blocks
}

// JoinPromptBlocks flattens blocks for harness protocols that only accept one string. The
// notice blocks stay clearly delimited prefixes.
func JoinPromptBlocks(blocks []string) string {
	return strings.Join(blocks, "\n\n")
}

// CoalescePrompt is PromptBlocks flattened for single-string harness inputs.
func CoalescePrompt(req RunTaskReq) string {
	return JoinPromptBlocks(PromptBlocks(req))
}
