package transpile

import (
	"fmt"

	ast "github.com/herrBez/baffo/ast"
)

type ApplyPluginsFuncCondition func(cursor *Cursor, c Constraints, ip *IngestPipeline) error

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

// MyIteration traverses the AST recursively, stopping at the first conversion error.
func (t Transpile) MyIteration(root []ast.BranchOrPlugin, constraint Constraints, applyPluginsFunc ApplyPluginsFuncCondition, ip *IngestPipeline) error {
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
			baseConstraint, err := transpileConstraint(constraint)
			if err != nil {
				return err
			}
			script := ""
			if baseConstraint != nil {
				script = script + fmt.Sprintf("field('%s.%s-base').set(%s);\n", TRANSPILER_PREFIX, branchName, *baseConstraint)
			} else {
				script = script + fmt.Sprintf("field('%s.%s-base').set(true);\n", TRANSPILER_PREFIX, branchName)
			}

			oldConstraints := constraint
			currentConstraints = AddCondToConstraint(oldConstraints, block.IfBlock.Condition)
			ifCondition, err := transpileConstraint(currentConstraints)
			if err != nil {
				return err
			}
			script = script + fmt.Sprintf("field('%s.%s').set(%s);\n", TRANSPILER_PREFIX, if_pipeline_name, *ifCondition)

			currentConstraints = AddCondToConstraint(constraint, ast.NewCondition(ast.NewNegativeConditionExpression(NotOperator, block.IfBlock.Condition)))

			elif_pipeline_names := make([]string, len(block.ElseIfBlock))
			elifConditions := make([]*string, len(block.ElseIfBlock))
			for i := range block.ElseIfBlock {
				elif_pipeline_names[i] = fmt.Sprintf("%s-elif-%d", branchName, i)

				oldConstraints := currentConstraints
				currentConstraints = AddCondToConstraint(oldConstraints, block.ElseIfBlock[i].Condition)

				elifConditions[i], err = transpileConstraint(currentConstraints)
				if err != nil {
					return err
				}
				script = script + fmt.Sprintf("field('%s.%s').set(%s);\n", TRANSPILER_PREFIX, elif_pipeline_names[i], *elifConditions[i])

				currentConstraints = AddCondToConstraint(oldConstraints, ast.NewCondition(ast.NewNegativeConditionExpression(NotOperator, block.ElseIfBlock[i].Condition)))

			}

			elseCondition, err := transpileConstraint(currentConstraints)
			if err != nil {
				return err
			}
			script = script + fmt.Sprintf("field('%s.%s').set(%s);", TRANSPILER_PREFIX, else_pipeline_name, *elseCondition)

			if t.fidelity {
				ip.Processors = append(ip.Processors, ScriptProcessor{
					Source: &script,
				}.WithDescription("Compute the branch conditions before executing the branches to avoid possible semantic errors"))
			}
			// Reuse the converted conditions unless the fidelity script stores their values.
			mergeBranch := func(name string, body []ast.BranchOrPlugin, cond *string) error {
				branch := NewIngestPipeline(name)
				if err := t.MyIteration(body, NewConstraintLiteral(), applyPluginsFunc, &branch); err != nil {
					return err
				}
				if t.fidelity {
					cond = new(fmt.Sprintf("ctx.%s['%s']", TRANSPILER_PREFIX, name))
				}
				t.mergeWithIPFidelity(ip, branch, cond)
				return nil
			}
			if err := mergeBranch(if_pipeline_name, block.IfBlock.Block, ifCondition); err != nil {
				return err
			}
			for i, elif := range block.ElseIfBlock {
				if err := mergeBranch(elif_pipeline_names[i], elif.Block, elifConditions[i]); err != nil {
					return err
				}
			}
			if err := mergeBranch(else_pipeline_name, block.ElseBlock.Block, elseCondition); err != nil {
				return err
			}

			c.parent[c.iter.index] = block

		case ast.Plugin, nil:
			if err := applyPluginsFunc(&c, constraint, ip); err != nil {
				return err
			}

		default:
			panic(fmt.Sprintf("type %T for block in ApplyPlugins not supported", c.parent[c.iter.index]))
		}

		c.iter.index += c.iter.step
	}

	return nil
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
