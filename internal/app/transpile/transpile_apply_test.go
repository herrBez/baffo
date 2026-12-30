package transpile

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	config "github.com/herrBez/baffo"
	ast "github.com/herrBez/baffo/ast"
)

func TestFidelityBranchPipelineNamesMatch(t *testing.T) {
	input := `filter {
  if [a] {
    mutate { add_field => { "x" => "y" } }
  } else if [b] {
    mutate { add_field => { "x" => "z" } }
  } else if [c] {
    mutate { add_field => { "x" => "w" } }
  } else {
    mutate { add_field => { "x" => "q" } }
  }
}`

	parsed, err := config.Parse("issue-34.conf", []byte(input))
	if err != nil {
		t.Fatalf("parse config: %v", err)
	}
	tree, ok := parsed.(ast.Config)
	if !ok {
		t.Fatalf("parse config returned %T, want ast.Config", parsed)
	}

	transpiler := Transpile{threshold: 1, fidelity: true}
	pipelines := transpiler.buildIngestPipeline("issue-34.conf", tree)
	if len(pipelines) == 0 {
		t.Fatal("buildIngestPipeline returned no pipelines")
	}

	main := pipelines[0]
	branchName := main.Name + "-branch-0"
	conditions := make(map[string]string)
	conditionScript := ""

	for _, processor := range main.Processors {
		switch p := processor.(type) {
		case ScriptProcessor:
			if p.Source != nil {
				conditionScript = *p.Source
			}
		case PipelineProcessor:
			if p.If != nil {
				conditions[p.Name] = *p.If
			}
		}
	}

	if conditionScript == "" {
		t.Fatal("fidelity condition script was not generated")
	}

	pipelineNames := []string{
		fmt.Sprintf("%s-if", branchName),
		fmt.Sprintf("%s-else", branchName),
	}
	for i := 0; i < 2; i++ {
		pipelineNames = append(pipelineNames, fmt.Sprintf("%s-elif-%d", branchName, i))
	}

	for _, pipelineName := range pipelineNames {
		write := fmt.Sprintf("field('%s.%s').set(", TRANSPILER_PREFIX, pipelineName)
		if !strings.Contains(conditionScript, write) {
			t.Errorf("condition script does not write %s; script:\n%s", write, conditionScript)
		}

		wantCondition := fmt.Sprintf("ctx.%s['%s']", TRANSPILER_PREFIX, pipelineName)
		if got := conditions[pipelineName]; got != wantCondition {
			t.Errorf("condition for %s = %q, want %q", pipelineName, got, wantCondition)
		}
	}
}

func TestKVSourceSelector(t *testing.T) {
	for _, tc := range []struct {
		options string
		want    string
	}{
		{`source => "[message]" tag_on_failure => ["custom_failure"]`, "message"},
		{`source => "[event][original]"`, "event.original"},
		{`source => "event.original"`, "event.original"},
		{`source => ""`, ""},
		{"", "message"},
	} {
		input := fmt.Sprintf("filter { kv { %s } }", tc.options)
		parsed, err := config.Parse("kv.conf", []byte(input))
		if err != nil {
			t.Fatalf("parse %q: %v", input, err)
		}
		transpiler := Transpile{threshold: 1}
		pipelines := transpiler.buildIngestPipeline("kv.conf", parsed.(ast.Config))
		if len(pipelines) == 0 || len(pipelines[0].Processors) == 0 {
			t.Fatalf("no processors for %q", input)
		}
		kv, ok := pipelines[0].Processors[0].(KVProcessor)
		if !ok {
			t.Fatalf("first processor for %q is %T, want KVProcessor", input, pipelines[0].Processors[0])
		}
		if kv.Field != tc.want {
			t.Errorf("%s: got field %q, want %q", input, kv.Field, tc.want)
		}
	}
}

func TestUUIDFilter(t *testing.T) {
	for _, tc := range []struct {
		name      string
		options   string
		path      []string
		overwrite bool
	}{
		{name: "top-level target", options: `target => "event_id"`, path: []string{"event_id"}},
		{name: "nested target", options: `target => "[event][id]" overwrite => true`, path: []string{"event", "id"}, overwrite: true},
		{name: "literal dotted target", options: `target => "event.id" overwrite => false`, path: []string{"event.id"}},
		{name: "quoted target", options: `target => "[event][a'b]"`, path: []string{"event", "a'b"}},
		{name: "missing target"},
		{name: "empty target", options: `target => ""`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := fmt.Sprintf(`filter { uuid { id => "uuid-test" %s } }`, tc.options)
			parsed, err := config.Parse("uuid.conf", []byte(input))
			if err != nil {
				t.Fatal(err)
			}
			transpiler := Transpile{threshold: 1}
			processors := transpiler.buildIngestPipeline("uuid.conf", parsed.(ast.Config))[0].Processors
			if tc.path == nil {
				if len(processors) != 0 {
					t.Fatalf("got %d processors for an empty target, want 0", len(processors))
				}
				return
			}
			if len(processors) != 1 {
				t.Fatalf("got %d processors, want 1", len(processors))
			}
			encoded, err := json.Marshal(processors[0])
			if err != nil {
				t.Fatal(err)
			}
			var output map[string]struct {
				Lang, Tag, Source string
				Params            struct {
					Path      []string `json:"target_path"`
					Overwrite *bool
				}
			}
			if err := json.Unmarshal(encoded, &output); err != nil {
				t.Fatal(err)
			}
			script, ok := output["script"]
			if !ok {
				t.Fatalf("expected script processor, got %s", encoded)
			}
			if script.Lang != "painless" || script.Tag != "uuid-test" {
				t.Errorf("language/tag = %s/%s, want painless/uuid-test", script.Lang, script.Tag)
			}
			if !slices.Equal(script.Params.Path, tc.path) {
				t.Errorf("target path = %v, want %v", script.Params.Path, tc.path)
			}
			if script.Params.Overwrite == nil || *script.Params.Overwrite != tc.overwrite {
				t.Errorf("expected overwrite parameter %t, got %s", tc.overwrite, encoded)
			}
			if !strings.Contains(script.Source, "if (params.overwrite || parent[field] == null)") ||
				!strings.Contains(script.Source, "UUID.randomUUID().toString()") ||
				strings.Contains(script.Source, "a'b") {
				t.Errorf("expected conditional, parameterized UUID generation script, got %s", script.Source)
			}
		})
	}
}
