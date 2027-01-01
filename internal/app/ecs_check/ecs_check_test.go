package ecs_check

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hashicorp/go-multierror"
)

func TestRunParseErrors(t *testing.T) {
	dir := t.TempDir()
	write := func(name, contents string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	valid := write("valid.conf", `filter { mutate { add_field => {"x" => "y"} } }`)
	invalid := write("invalid.conf", `filter { mutate { add_field => {"x" => } } }`)
	second := write("second.conf", "nonsense")
	missing := filepath.Join(dir, "missing.conf")

	t.Run("valid file and directory", func(t *testing.T) {
		if err := New().Run([]string{valid, dir}); err != nil {
			t.Fatalf("valid configuration: %v", err)
		}
	})
	t.Run("invalid file", func(t *testing.T) {
		err := New().Run([]string{invalid})
		if err == nil {
			t.Fatal("invalid configuration reported success")
		}
		if !strings.Contains(err.Error(), invalid) || !strings.Contains(err.Error(), "Parsing error") {
			t.Errorf("error lacks filename or parse detail: %v", err)
		}
	})
	t.Run("mixed files", func(t *testing.T) {
		err := New().Run([]string{invalid, valid, dir, missing, second})
		var aggregate *multierror.Error
		if !errors.As(err, &aggregate) {
			t.Fatalf("want aggregated errors, got %v", err)
		}
		if got := len(aggregate.Errors); got != 3 {
			t.Fatalf("got %d errors, want 3: %v", got, err)
		}
		for i, path := range []string{invalid, missing, second} {
			if !strings.Contains(aggregate.Errors[i].Error(), path) {
				t.Errorf("error %d lacks filename %q: %v", i, path, aggregate.Errors[i])
			}
		}
		for _, i := range []int{0, 2} {
			if !strings.Contains(aggregate.Errors[i].Error(), "Parsing error") {
				t.Errorf("error %d lacks parse detail: %v", i, aggregate.Errors[i])
			}
		}
		if !strings.Contains(aggregate.Errors[2].Error(), "expect plugin type") {
			t.Errorf("nonfatal parser error lacks farthest failure: %v", aggregate.Errors[2])
		}
	})
}
