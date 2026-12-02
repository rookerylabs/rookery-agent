package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"unicode"

	api "github.com/rookerylabs/rookery-agent-api"
)

var validSecretNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

func validSecretName(name string) error {
	if !validSecretNameRe.MatchString(name) {
		return errValidation("invalid secret name %q", name)
	}
	return nil
}

func validImageRef(ref string) error {
	if ref == "" || len(ref) > 512 {
		return errValidation("invalid image reference")
	}
	if strings.HasPrefix(ref, "-") {
		return errValidation("invalid image reference")
	}
	for _, r := range ref {
		if unicode.IsSpace(r) || r < 0x20 || r == 0x7f {
			return errValidation("invalid image reference")
		}
	}
	return nil
}

// extractUnitImage parses a Quadlet file and returns the first Image= value
// from a [Container] or [Image] section, ignoring comments and other sections.
func extractUnitImage(data []byte) (string, error) {
	section := ""
	for _, rawLine := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}
		if section != "Container" && section != "Image" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(k) != "Image" {
			continue
		}
		img := strings.TrimSpace(v)
		if err := validImageRef(img); err != nil {
			return "", err
		}
		return img, nil
	}
	return "", errValidation("unit has no Image= directive in [Container] or [Image]")
}

// UpdateUnit reads a Quadlet unit file, pulls its referenced container image
// within the scope, and restarts the generated systemd service.
func (s *Scope) UpdateUnit(ctx context.Context, name string) (api.UpdateResult, error) {
	res := api.UpdateResult{Unit: name}
	if err := validUnitName(name); err != nil {
		res.Error = err.Error()
		return res, err
	}
	data, err := s.ReadFile(name)
	if err != nil {
		return res, err
	}
	image, err := extractUnitImage(data)
	if err != nil {
		res.Error = err.Error()
		return res, err
	}
	res.Image = image

	var out string
	if s.System {
		out, err = run(ctx, "podman", "pull", "--", image)
	} else {
		out, err = s.runAsUser(ctx, "podman", "pull", "--", image)
	}
	res.Output = strings.TrimSpace(out)
	if err != nil {
		res.Error = "image pull failed"
		return res, err
	}
	res.Pulled = true

	_, service, _ := unitOf(name)
	if err := s.Action(ctx, service, api.ActionRestart); err != nil {
		res.Error = "unit restart failed"
		return res, err
	}
	res.Restarted = true
	return res, nil
}

// PruneImages prunes unused images in the scope via Podman's libpod API.
func (s *Scope) PruneImages(ctx context.Context, all bool) (api.PruneResult, error) {
	path := "/images/prune"
	if all {
		path += "?all=true"
	}
	body, err := s.podPostRaw(ctx, path)
	if err != nil {
		return api.PruneResult{}, err
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return api.PruneResult{}, nil
	}
	var report []struct {
		ID   string `json:"Id"`
		Size int64  `json:"Size"`
		Err  string `json:"Err"`
	}
	if err := json.Unmarshal(trimmed, &report); err != nil {
		return api.PruneResult{}, fmt.Errorf("parse prune response: %w", err)
	}
	var res api.PruneResult
	for _, entry := range report {
		if entry.Err != "" {
			continue
		}
		if entry.ID != "" {
			res.Deleted = append(res.Deleted, entry.ID)
		}
		if entry.Size > 0 {
			res.ReclaimedBytes += entry.Size
		}
	}
	return res, nil
}

// ListSecrets returns Podman secret metadata (never secret values) in the scope.
func (s *Scope) ListSecrets(ctx context.Context) ([]api.Secret, error) {
	body, err := s.podGetRaw(ctx, "/secrets/json")
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return []api.Secret{}, nil
	}
	var raw []struct {
		ID        string `json:"ID"`
		Name      string `json:"Name"`
		CreatedAt string `json:"CreatedAt"`
		Created   string `json:"Created"`
		Spec      struct {
			Name string `json:"Name"`
		} `json:"Spec"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return nil, fmt.Errorf("parse secrets response: %w", err)
	}
	out := make([]api.Secret, 0, len(raw))
	for _, item := range raw {
		name := item.Spec.Name
		if name == "" {
			name = item.Name
		}
		created := item.CreatedAt
		if created == "" {
			created = item.Created
		}
		out = append(out, api.Secret{
			ID:      item.ID,
			Name:    name,
			Created: created,
		})
	}
	return out, nil
}

// CreateSecret creates a Podman secret in the scope, piping value strictly over
// stdin so it never appears on argv or in logs.
func (s *Scope) CreateSecret(ctx context.Context, name, value string) (api.Secret, error) {
	if err := validSecretName(name); err != nil {
		return api.Secret{}, err
	}
	if value == "" {
		return api.Secret{}, errValidation("secret value is required")
	}
	var (
		out string
		err error
	)
	stdin := strings.NewReader(value)
	if s.System {
		out, err = runWithStdin(ctx, stdin, "podman", "secret", "create", "--", name, "-")
	} else {
		out, err = s.runAsUserWithStdin(ctx, stdin, "podman", "secret", "create", "--", name, "-")
	}
	if err != nil {
		return api.Secret{}, err
	}
	return api.Secret{
		ID:   strings.TrimSpace(out),
		Name: name,
	}, nil
}

// DeleteSecret removes a Podman secret by name in the scope.
func (s *Scope) DeleteSecret(ctx context.Context, name string) error {
	if err := validSecretName(name); err != nil {
		return err
	}
	var err error
	if s.System {
		_, err = run(ctx, "podman", "secret", "rm", "--", name)
	} else {
		_, err = s.runAsUser(ctx, "podman", "secret", "rm", "--", name)
	}
	return err
}
