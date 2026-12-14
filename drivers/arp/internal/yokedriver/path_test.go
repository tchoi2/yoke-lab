package yokedriver

import (
	"errors"
	"testing"

	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

func TestValidateWorkDir(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"", "/workspace", false},
		{"/workspace", "/workspace", false},
		{"/workspace/app/", "/workspace/app", false},
		{"/", "", true},
		{"workspace", "", true},
		{"/workspace/../etc", "", true},
		{"/workspace\\bad", "", true},
		{"/workspace/\x00bad", "", true},
	}
	for _, tc := range cases {
		got, err := ValidateWorkDir(tc.in)
		if tc.wantErr {
			if !errors.Is(err, sandboxdriver.ErrPathViolation) {
				t.Errorf("ValidateWorkDir(%q): want sandboxdriver.ErrPathViolation, got %v", tc.in, err)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("ValidateWorkDir(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}
}

func TestValidateWorkspaceRelPath(t *testing.T) {
	valid := []struct {
		in       string
		allowDot bool
		want     string
	}{
		{"src/app.go", false, "src/app.go"},
		{"./src/app.go", false, "src/app.go"},
		{"", true, "."},
		{".", true, "."},
		{"a/b/c.txt", false, "a/b/c.txt"},
	}
	for _, tc := range valid {
		got, err := ValidateWorkspaceRelPath(tc.in, tc.allowDot)
		if err != nil || got != tc.want {
			t.Errorf("ValidateWorkspaceRelPath(%q, %v) = (%q, %v), want (%q, nil)", tc.in, tc.allowDot, got, err, tc.want)
		}
	}

	invalid := []struct {
		in       string
		allowDot bool
	}{
		{"", false},
		{".", false},
		{"..", false},
		{"..", true},
		{"../outside.txt", false},
		{"src/../../outside.txt", false},
		{"/etc/passwd", false},
		{"/workspace/file.txt", true},
		{"src\\app.go", false},
		{"src/bad\x00.txt", false},
	}
	for _, tc := range invalid {
		if _, err := ValidateWorkspaceRelPath(tc.in, tc.allowDot); !errors.Is(err, sandboxdriver.ErrPathViolation) {
			t.Errorf("ValidateWorkspaceRelPath(%q, %v): want sandboxdriver.ErrPathViolation, got %v", tc.in, tc.allowDot, err)
		}
	}
}

func TestValidateGitBaseRef(t *testing.T) {
	okRefs := []string{"", "HEAD", "main", "refs/heads/main", "v1.2.3", "abc123def456", "HEAD~1", "main^2"}
	for _, ref := range okRefs {
		if _, err := ValidateGitBaseRef(ref); err != nil {
			t.Errorf("ValidateGitBaseRef(%q) unexpected error: %v", ref, err)
		}
	}

	badRefs := []string{
		"--upload-pack=evil",
		"-c",
		"main..HEAD",
		"HEAD@{0}",
		"main;id",
		"main rev",
		"refs//heads/main",
		"HEAD\n--flag",
	}
	for _, ref := range badRefs {
		if _, err := ValidateGitBaseRef(ref); !errors.Is(err, sandboxdriver.ErrInvalidParams) {
			t.Errorf("ValidateGitBaseRef(%q): want sandboxdriver.ErrInvalidParams, got %v", ref, err)
		}
	}
}
