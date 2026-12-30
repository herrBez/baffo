package transpile

import (
	"fmt"
	"strings"
	"testing"

	config "github.com/herrBez/baffo"
	ast "github.com/herrBez/baffo/ast"
)

func TestTranspileRejectsInvalidMatch(t *testing.T) {
	for _, tc := range []struct {
		name   string
		filter string
		want   string
	}{
		{"date empty", "date { match => [] }", "date"},
		{"date without a format", `date { match => ["timestamp"] }`, "date"},
		{"date non-string format", `date { match => ["timestamp", 42] }`, "date"},
		{"date empty field", `date { match => ["", "ISO8601"] }`, "date"},
		{"date empty format", `date { match => ["timestamp", "ISO8601", ""] }`, "date"},
		{"grok empty field in pair", `grok { match => ["", "%{WORD:x}"] }`, "grok"},
		{"grok empty pattern in pair", `grok { match => ["message", ""] }`, "grok"},
		{"grok empty field in hash", `grok { match => { "" => "%{WORD:x}" } }`, "grok"},
		{"grok empty string pattern", `grok { match => { "message" => "" } }`, "grok"},
		{"grok empty pattern in list", `grok { match => { "message" => ["%{WORD:x}", ""] } }`, "grok"},
		{"grok empty array", "grok { match => [] }", "grok"},
		{"grok empty hash", "grok { match => {} }", "grok"},
		{"grok empty patterns", `grok { match => { "message" => [] } }`, "grok"},
		{"grok missing match", "grok {}", "grok"},
		{"grok odd array", `grok { match => ["message"] }`, "grok"},
		{"grok string instead of a map", `grok { match => "message" }`, "grok"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := "filter { if [message] { " + tc.filter + " } }"
			err := (Transpile{inline: true, log_level: level["error"]}).Run([]string{input})
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "match") {
				t.Fatalf("Run returned %v, want a %s match validation error", err, tc.want)
			}
		})
	}
}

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
	pipelines, err := transpiler.buildIngestPipeline("issue-34.conf", tree)
	if err != nil {
		t.Fatal(err)
	}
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
