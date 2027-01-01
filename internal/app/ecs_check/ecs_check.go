package ecs_check

import (
	"log"
	"os"
	"strings"

	"github.com/herrBez/baffo/ast/astutil"

	"github.com/hashicorp/go-multierror"
	"github.com/pkg/errors"

	"reflect"

	config "github.com/herrBez/baffo"
	"github.com/herrBez/baffo/internal/format"

	ast "github.com/herrBez/baffo/ast"
)

type ECSCheck struct{}

func New() ECSCheck {
	return ECSCheck{}
}

func (f ECSCheck) Run(args []string) error {
	var result *multierror.Error

	for _, filename := range args {
		stat, err := os.Stat(filename)
		if err != nil {
			result = multierror.Append(result, errors.Errorf("%s: %v", filename, err))
			continue
		}
		if stat.IsDir() {
			continue
		}

		res, err := config.ParseFile(filename, config.IgnoreComments(true))
		if err != nil {
			if errMsg, hasErr := config.GetFarthestFailure(); hasErr {
				if !strings.Contains(err.Error(), errMsg) {
					err = errors.Errorf("%v\n%s", err, errMsg)
				}
			}
			result = multierror.Append(result, errors.Errorf("%s: %v", filename, err))
			continue
		}

		var tree ast.Config = res.(ast.Config)
		log.Println(reflect.TypeOf(tree))

		var input_plugin_names []string = getAllPluginNames(tree.Input)
		var filter_plugin_names []string = getAllPluginNames(tree.Filter)
		var output_plugin_names []string = getAllPluginNames(tree.Output)

		// Analyze Input
		log.Println(input_plugin_names)
		log.Println(filter_plugin_names)
		log.Println(output_plugin_names)
	}

	if result != nil {
		result.ErrorFormat = format.MultiErr
		return result
	}

	return nil
}

func getAllPluginNames(plugin_section []ast.PluginSection) []string {
	var plugin_names []string
	applyFunc := func(c *astutil.Cursor) {
		// count++
		plugin_names = append(plugin_names, c.Plugin().Name())
	}

	for _, element := range plugin_section {
		astutil.ApplyPlugins(element.BranchOrPlugins, applyFunc)
	}
	return plugin_names
}
