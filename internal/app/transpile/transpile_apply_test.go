package transpile

import (
	"fmt"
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

func TestDefaultTagOnFailure(t *testing.T) {
	for _, tc := range []struct {
		plugin  string
		options string
		want    string
	}{
		{"date", `match => ["message", "ISO8601"]`, "_dateparsefailure"},
		{"geoip", `source => "ip" fields => ["city_name"]`, "_geoip_lookup_failure"},
		{"grok", `match => { "message" => "%{WORD}" }`, "_grokparsefailure"},
		{"urldecode", `field => "message"`, "_urldecodefailure"},
		{"mutate", `convert => { "message" => "integer" }`, "_mutate_error"},
		{"kv", `source => "message"`, "_kv_filter_error"},
		{"json", `source => "message"`, "_jsonparsefailure"},
		{"dissect", `mapping => { "message" => "%{word} %{rest}" }`, "_dissectfailure"},
	} {
		t.Run(tc.plugin, func(t *testing.T) {
			input := fmt.Sprintf("filter { %s { %s } }", tc.plugin, tc.options)
			parsed, err := config.Parse("failure.conf", []byte(input))
			if err != nil {
				t.Fatalf("parse config: %v", err)
			}
			// Local error handling should append the Logstash plugin's default
			// tag, whereas global handling intentionally emits no local tag.
			for _, local := range []bool{true, false} {
				transpiler := Transpile{threshold: 10, deal_with_error_locally: local}
				pipelines := transpiler.buildIngestPipeline("failure.conf", parsed.(ast.Config))
				if len(pipelines) == 0 || len(pipelines[0].Processors) == 0 {
					t.Fatal("no processors")
				}
				processor, ok := pipelines[0].Processors[0].(CF)
				if !ok {
					t.Fatalf("processor %T has no common fields", pipelines[0].Processors[0])
				}
				onFailure := processor.GetOnFailure()
				if !local {
					if len(onFailure) != 0 {
						t.Errorf("global error handling: got %v, want no local handlers", onFailure)
					}
					continue
				}
				if len(onFailure) != 1 {
					t.Fatalf("got %d failure handlers, want 1", len(onFailure))
				}
				handler, ok := onFailure[0].(AppendProcessor)
				if !ok || handler.Field != "tags" || len(handler.Value) != 1 || handler.Value[0] != tc.want {
					t.Errorf("got failure handler %#v, want append of %q to tags", onFailure[0], tc.want)
				}
			}
		})
	}
}
