package config

import (
	"os"
	"reflect"
	"strings"
	"testing"
)

// legacyFields are deliberately undocumented: they only exist to explain a
// rename.
var legacyFields = map[string]bool{
	"block_udp_ports": true,
	"block_all_udp":   true,
	"tunnel_icmp":     true,
}

func collectYamlTags(t reflect.Type, out map[string]bool) {
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		tag := strings.Split(f.Tag.Get("yaml"), ",")[0]
		if tag == "" || tag == "-" || legacyFields[tag] {
			continue
		}
		out[tag] = true

		ft := f.Type
		for ft.Kind() == reflect.Pointer || ft.Kind() == reflect.Slice || ft.Kind() == reflect.Array {
			ft = ft.Elem()
		}
		if ft.Kind() == reflect.Struct {
			collectYamlTags(ft, out)
		}
	}
}

// TestEverySettingIsDocumented keeps README.md and the in-app documentation in
// sync with the configuration structs: every YAML field must appear in both,
// written as code.
func TestEverySettingIsDocumented(t *testing.T) {
	tags := map[string]bool{}
	collectYamlTags(reflect.TypeOf(Config{}), tags)

	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	docs, err := os.ReadFile("../admin/ui/documentation.html")
	if err != nil {
		t.Fatal(err)
	}

	for tag := range tags {
		if !strings.Contains(string(readme), "`"+tag+"`") {
			t.Errorf("README.md does not document %q", tag)
		}
		if !strings.Contains(string(docs), "<code>"+tag+"</code>") {
			t.Errorf("documentation.html does not document %q", tag)
		}
	}
}
