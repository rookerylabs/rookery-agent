package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFakeAgentGen(t *testing.T, dir, body string) string {
	t.Helper()
	p := filepath.Join(dir, "fake-gen")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestScopeValidate(t *testing.T) {
	orig := GeneratorCandidates
	defer func() { GeneratorCandidates = orig }()

	t.Run("reject", func(t *testing.T) {
		tmp := t.TempDir()
		gen := writeFakeAgentGen(t, tmp, `echo "x.container: Invalid key Bogus in section Container"
exit 1`)
		GeneratorCandidates = []string{gen}
		sc := &Scope{ID: "system", System: true}
		res, err := sc.Validate(context.Background(), "x.container", []byte("[Container]\nImage=x\nBogus=yes\n"))
		if err != nil {
			t.Fatalf("unexpected err %v", err)
		}
		if res.Available != true || res.Valid != false {
			t.Fatalf("expected invalid, got %+v", res)
		}
		if !strings.Contains(res.Output, "Invalid key Bogus") {
			t.Fatalf("output %q", res.Output)
		}
		if len(res.Issues) != 1 || res.Issues[0].Message != "Invalid key Bogus in section Container" {
			t.Fatalf("issues %+v", res.Issues)
		}
	})

	t.Run("accept", func(t *testing.T) {
		tmp := t.TempDir()
		gen := writeFakeAgentGen(t, tmp, `exit 0`)
		GeneratorCandidates = []string{gen}
		sc := &Scope{ID: "system", System: true}
		res, err := sc.Validate(context.Background(), "x.container", []byte("[Container]\nImage=x\n"))
		if err != nil {
			t.Fatalf("err %v", err)
		}
		if !res.Valid || !res.Available {
			t.Fatalf("expected valid, got %+v", res)
		}
	})

	t.Run("user scope argv -user", func(t *testing.T) {
		tmp := t.TempDir()
		argsFile := filepath.Join(tmp, "args")
		gen := writeFakeAgentGen(t, tmp, `echo "$*" > "`+argsFile+`"
exit 0`)
		GeneratorCandidates = []string{gen}
		sc := &Scope{ID: "bob", User: "bob", System: false, UID: 1000}
		_, err := sc.Validate(context.Background(), "x.container", []byte("[Container]\nImage=x\n"))
		if err != nil {
			t.Fatalf("err %v", err)
		}
		args, _ := os.ReadFile(argsFile)
		if !strings.Contains(string(args), "-user") {
			t.Fatalf("expected -user in %q", string(args))
		}
		if !strings.Contains(string(args), "-dryrun") {
			t.Fatalf("expected -dryrun in %q", string(args))
		}
	})

	t.Run("absent generator", func(t *testing.T) {
		GeneratorCandidates = []string{"/nonexistent/quadlet"}
		sc := &Scope{ID: "system", System: true}
		res, err := sc.Validate(context.Background(), "x.container", []byte("hi"))
		if err != nil {
			t.Fatalf("err %v", err)
		}
		if res.Available != false || res.Valid != true {
			t.Fatalf("expected unavailable, got %+v", res)
		}
	})

	t.Run("invalid unit name rejected", func(t *testing.T) {
		tmp := t.TempDir()
		gen := writeFakeAgentGen(t, tmp, `exit 0`)
		GeneratorCandidates = []string{gen}
		sc := &Scope{ID: "system", System: true}
		_, err := sc.Validate(context.Background(), "../bad.container", []byte("hi"))
		if err == nil {
			t.Fatalf("expected error for invalid name")
		}
	})

	t.Run("5.x positioned", func(t *testing.T) {
		tmp := t.TempDir()
		gen := writeFakeAgentGen(t, tmp, `echo "/tmp/rookery-agent-validate-xyz/x.container:5:4: Invalid key"
exit 1`)
		GeneratorCandidates = []string{gen}
		sc := &Scope{ID: "system", System: true}
		res, _ := sc.Validate(context.Background(), "x.container", []byte("hi"))
		if len(res.Issues) != 1 || res.Issues[0].Line != 5 || res.Issues[0].Col != 4 {
			t.Fatalf("issues %+v", res.Issues)
		}
	})

	t.Run("non-executable generator skipped", func(t *testing.T) {
		tmp := t.TempDir()
		p := filepath.Join(tmp, "nonexec-gen")
		if err := os.WriteFile(p, []byte("#!/bin/sh\nexit 0\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		GeneratorCandidates = []string{p}
		sc := &Scope{ID: "system", System: true}
		res, err := sc.Validate(context.Background(), "x.container", []byte("hi"))
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if res.Available {
			t.Fatalf("expected non-executable generator to be skipped, got %+v", res)
		}
	})

	t.Run("strips ROOKERY_AGENT_ env vars", func(t *testing.T) {
		t.Setenv("ROOKERY_AGENT_TOKEN", "super-secret-token")
		t.Setenv("ROOKERY_AGENT_EXTRA", "also-secret")
		tmp := t.TempDir()
		envFile := filepath.Join(tmp, "env.txt")
		gen := writeFakeAgentGen(t, tmp, `env > "`+envFile+`"
exit 0`)
		GeneratorCandidates = []string{gen}
		for _, sc := range []*Scope{
			{ID: "system", System: true},
			{ID: "bob", User: "bob", System: false, UID: os.Getuid(), GID: os.Getgid(), Home: tmp},
		} {
			if _, err := sc.Validate(context.Background(), "x.container", []byte("[Container]\nImage=x\n")); err != nil {
				t.Fatalf("scope %s: %v", sc.ID, err)
			}
			got, err := os.ReadFile(envFile)
			if err != nil {
				t.Fatal(err)
			}
			for _, line := range strings.Split(string(got), "\n") {
				if strings.HasPrefix(line, "ROOKERY_AGENT_") || strings.Contains(line, "super-secret-token") {
					t.Fatalf("scope %s leaked ROOKERY_AGENT_ env line: %s", sc.ID, line)
				}
			}
		}
	})
}
