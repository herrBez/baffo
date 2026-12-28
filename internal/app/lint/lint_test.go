package lint

import (
	"os"
	"path/filepath"
	"testing"

	config "github.com/herrBez/baffo"
	"github.com/herrBez/baffo/ast"
)

func TestAutoFixIDPreservesSections(t *testing.T) {
	for _, tc := range []struct {
		name, input, want string
	}{
		{
			name: "all IDs missing",
			input: `input { stdin { } }
filter { mutate { add_field => {"x" => "y"} } }
output { stdout { } }`,
			want: `input { stdin { id => "stdin-1" } }
filter { mutate { add_field => {"x" => "y"} id => "mutate-2" } }
output { stdout { id => "stdout-3" } }`,
		},
		{
			name: "only filter ID missing",
			input: `input { stdin { id => "source" } }
filter { mutate { } }
output { stdout { id => "sink" } }`,
			want: `input { stdin { id => "source" } }
filter { mutate { id => "mutate-2" } }
output { stdout { id => "sink" } }`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "lint.conf")
			if err := os.WriteFile(path, []byte(tc.input), 0600); err != nil {
				t.Fatal(err)
			}
			if err := New(true).Run([]string{path}); err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			want, err := config.Parse("want.conf", []byte(tc.want))
			if err != nil {
				t.Fatal(err)
			}
			if expected := want.(ast.Config).String(); string(got) != expected {
				t.Errorf("rewritten config:\n%s\nwant:\n%s", got, expected)
			}
		})
	}
}
