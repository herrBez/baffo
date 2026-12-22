package transpile

import (
	"fmt"

	ast "github.com/herrBez/baffo/ast"
)

type ApplyPluginsFuncCondition func(cursor *Cursor, c Constraints, ip *IngestPipeline)

func (t Transpile) mergeWithIPFidelity(ip *IngestPipeline, tmp_ip IngestPipeline, cond *string) {
	if len(tmp_ip.Processors) < t.threshold {
		for _, tp := range tmp_ip.Processors {
			ip.Processors = append(ip.Processors, tp.WithIf(cond, true))
		}
	} else {
		ip.Processors = append(ip.Processors,
			PipelineProcessor{
				Pipeline: &tmp_ip,
				Name:     tmp_ip.Name,
			}.WithIf(cond, true),
		)
	}
}

// ApplyPlugins traverses an AST recursively, starting with root, and calling
// applyPluginsFunc for each plugin. Apply returns the AST, possibly modified.
func (t Transpile) MyIteration(root []ast.BranchOrPlugin, constraint Constraints, applyPluginsFunc ApplyPluginsFuncCondition, ip *IngestPipeline) IngestPipeline {
	c := Cursor{
		parent: root,
		iter: iterator{
			index: 0,
			step:  1,
		},
	}

	for {
		if c.iter.index >= len(c.parent) {
			break
		}

		c.iter.step = 1

		switch block := c.parent[c.iter.index].(type) {

		case ast.Branch:
			branchName := fmt.Sprintf("%s-branch-%d", ip.Name, c.iter.index)

			if_pipeline_name := fmt.Sprintf("%s-if", branchName)
			else_pipeline_name := fmt.Sprintf("%s-else", branchName)

			currentConstraints := constraint

			NotOperator := ast.BooleanOperator{
				Op:    ast.NoOperator,
				Start: block.Pos(),
			}

			// Compute the conditions before executing the branches to keep the same
			// semantic of if, else-if, ..., else
			baseConstraint := transpileConstraint(constraint)
			script := ""
			if baseConstraint != nil {
				script = script + fmt.Sprintf("field('%s.%s-base').set(%s);\n", TRANSPILER_PREFIX, branchName, *baseConstraint)
			} else {
				script = script + fmt.Sprintf("field('%s.%s-base').set(true);\n", TRANSPILER_PREFIX, branchName)
			}

			oldConstraints := constraint
			currentConstraints = AddCondToConstraint(oldConstraints, block.IfBlock.Condition)
			baseConstraint = transpileConstraint(currentConstraints)

			if baseConstraint != nil {
				script = script + fmt.Sprintf("field('%s.%s').set(%s);\n", TRANSPILER_PREFIX, if_pipeline_name, *baseConstraint)
			}

			currentConstraints = AddCondToConstraint(constraint, ast.NewCondition(ast.NewNegativeConditionExpression(NotOperator, block.IfBlock.Condition)))

			elif_pipeline_names := make([]string, len(block.ElseIfBlock))
			for i := range block.ElseIfBlock {
				elif_pipeline_names[i] = fmt.Sprintf("%s-elif-%d", branchName, i)

				oldConstraints := currentConstraints
				currentConstraints = AddCondToConstraint(oldConstraints, block.ElseIfBlock[i].Condition)

				script = script + fmt.Sprintf("field('%s.%s').set(%s);\n", TRANSPILER_PREFIX, elif_pipeline_names[i], *transpileConstraint(currentConstraints))

				currentConstraints = AddCondToConstraint(oldConstraints, ast.NewCondition(ast.NewNegativeConditionExpression(NotOperator, block.ElseIfBlock[i].Condition)))

			}

			script = script + fmt.Sprintf("field('%s.%s').set(%s);", TRANSPILER_PREFIX, else_pipeline_name, *transpileConstraint(currentConstraints))

			if t.fidelity {
				ip.Processors = append(ip.Processors, ScriptProcessor{
					Source: &script,
				}.WithDescription("Compute the branch conditions before executing the branches to avoid possible semantic errors"))
			}
			// IF
			// compute the current Constraint "inherited + if condition"
			// create a new temporary pipeline and iterate recursively
			// Merge the current Pipeline and the temporary Pipeline

			oldConstraints = constraint
			currentConstraints = AddCondToConstraint(oldConstraints, block.IfBlock.Condition)

			tmp_ip := NewIngestPipeline(if_pipeline_name)

			t.MyIteration(block.IfBlock.Block, NewConstraintLiteral(), applyPluginsFunc, &tmp_ip)

			var cond *string

			if !t.fidelity {
				cond = transpileConstraint(currentConstraints)
			} else {
				cond = new(fmt.Sprintf("ctx.%s['%s']", TRANSPILER_PREFIX, if_pipeline_name))
			}

			// mergeWithIP(ip, tmp_ip, currentConstraints, t.threshold)
			t.mergeWithIPFidelity(ip, tmp_ip, cond)

			// Else-If
			// else-if-1 constraint = "inherited + negate if condition"
			// else-if-2 constraint = "inherited + negate if condition + negate elseif 1 constraint"
			// ...

			currentConstraints = AddCondToConstraint(constraint, ast.NewCondition(ast.NewNegativeConditionExpression(NotOperator, block.IfBlock.Condition)))

			for i := range block.ElseIfBlock {
				tmp_ip = NewIngestPipeline(elif_pipeline_names[i])

				t.MyIteration(block.ElseIfBlock[i].Block, NewConstraintLiteral(), applyPluginsFunc, &tmp_ip)

				oldConstraints := currentConstraints
				currentConstraints = AddCondToConstraint(oldConstraints, block.ElseIfBlock[i].Condition)

				// mergeWithIP(ip, tmp_ip, currentConstraints, t.threshold)

				if !t.fidelity {
					cond = transpileConstraint(currentConstraints)
				} else {
					cond = new(fmt.Sprintf("ctx.%s['%s']", TRANSPILER_PREFIX, elif_pipeline_names[i]))
				}

				t.mergeWithIPFidelity(ip, tmp_ip, cond)

				currentConstraints = AddCondToConstraint(oldConstraints, ast.NewCondition(ast.NewNegativeConditionExpression(NotOperator, block.ElseIfBlock[i].Condition)))

			}

			// Else
			// else condition = "inherited + negate if condition + for 1..N negate else if $i condition"
			tmp_ip = NewIngestPipeline(else_pipeline_name)
			t.MyIteration(block.ElseBlock.Block, NewConstraintLiteral(), applyPluginsFunc, &tmp_ip)

			if !t.fidelity {
				cond = transpileConstraint(currentConstraints)
			} else {
				cond = new(fmt.Sprintf("ctx.%s['%s']", TRANSPILER_PREFIX, else_pipeline_name))
			}
			// mergeWithIP(ip, tmp_ip, currentConstraints, t.threshold)
			t.mergeWithIPFidelity(ip, tmp_ip, cond)

			c.parent[c.iter.index] = block

		case ast.Plugin:
			applyPluginsFunc(&c, constraint, ip)

		case nil:
			applyPluginsFunc(&c, constraint, ip)

		default:
			panic(fmt.Sprintf("type %T for block in ApplyPlugins not supported", c.parent[c.iter.index]))
		}

		c.iter.index += c.iter.step
	}

	return NewIngestPipeline("placeholder")
}

// An iterator controls iteration over a slice of nodes.
type iterator struct {
	index, step int
}

// A Cursor describes a plugin encountered during ApplyPlugins.
// Information about the node and its parent is available from the Plugin,
// Parent and Index methods.
//
// The methods Replace and Delete can be used to change the AST without
// disrupting ApplyPlugins.
type Cursor struct {
	parent []ast.BranchOrPlugin
	iter   iterator // valid if non-nil
}

// Plugin returns the current Plugin.
func (c *Cursor) Plugin() *ast.Plugin {
	p, ok := c.parent[c.iter.index].(ast.Plugin)
	if !ok {
		var p *ast.Plugin
		return p
	}
	return &p
}
