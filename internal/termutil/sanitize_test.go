package termutil

import (
	"strings"
	"testing"
)

func TestSanitizeForTerminalControlsAndBidi(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "plain_utf8_preserved",
			in:   "hello 世界\n\tline2",
			want: "hello 世界\n\tline2",
		},
		{
			name: "ansi_osc_and_cr",
			in:   "\x1b[31mred\x1b]52;c;YQ==\x07\roverwrite\x7f\u009b2J",
			want: `\x1b[31mred\x1b]52;c;YQ==\x07\roverwrite\x7f\x9b2J`,
		},
		{
			name: "rlo_filename_spoof",
			in:   "invoice_\u202egnp.exe",
			want: `invoice_\u202egnp.exe`,
		},
		{
			name: "bidi_isolates_and_marks",
			in:   "\u2066a\u2067b\u2068c\u2069\u202a\u202b\u202c\u202d\u202e\u200e\u200f\u061c",
			want: `\u2066a\u2067b\u2068c\u2069\u202a\u202b\u202c\u202d\u202e\u200e\u200f\u061c`,
		},
		{
			name: "patch_with_rlo_and_esc",
			in:   "+++ b/src/\u202eog.sh\n+\x1b[2Kharmless\rrm -rf /",
			want: "+++ b/src/\\u202eog.sh\n+\\x1b[2Kharmless\\rrm -rf /",
		},
		{
			name: "invalid_utf8_bytes",
			in:   string([]byte{'a', 0xff, 0xfe, 'b'}),
			want: `a\xff\xfeb`,
		},
		{
			name: "line_and_paragraph_separators",
			in:   "line1\u2028line2\u2029para",
			want: `line1\u2028line2\u2029para`,
		},
		{
			name: "zero_width_and_bom",
			in:   "\ufeffab\u200bc\u200cd\u200de",
			want: `\ufeffab\u200bc\u200cd\u200de`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := SanitizeForTerminal(tc.in)
			if got != tc.want {
				t.Fatalf("SanitizeForTerminal(%q)\n got: %q\nwant: %q", tc.in, got, tc.want)
			}
			for _, bad := range []string{
				"\x1b", "\r", "\x07", "\u202e", "\u2066", "\u2067", "\u2068", "\u2069",
				"\u200e", "\u200f", "\u061c", "\u2028", "\u2029", "\u200b", "\u200c", "\u200d", "\ufeff",
			} {
				if strings.Contains(got, bad) {
					t.Fatalf("sanitized output still contains raw control %q: %q", bad, got)
				}
			}
		})
	}
}
