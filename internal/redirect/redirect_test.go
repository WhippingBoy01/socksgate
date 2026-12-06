package redirect

import (
	"bytes"
	"testing"

	"github.com/cilium/ebpf"
)

// TestObjectSpec parses the embedded eBPF object without touching the kernel.
// It guards against accidental breakage of the ELF, map definitions or section
// names (for example after editing tc_redirect.c).
func TestObjectSpec(t *testing.T) {
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(objectELF))
	if err != nil {
		t.Fatalf("parse embedded object: %v", err)
	}

	for _, name := range []string{progIngress, progEgress} {
		prog := spec.Programs[name]
		if prog == nil {
			t.Fatalf("program %q missing", name)
		}
		if prog.Type != ebpf.SchedCLS {
			t.Errorf("program %q has type %s, want SchedCLS", name, prog.Type)
		}
	}

	for _, name := range []string{mapFlow, mapConfig, mapLocalIP, mapUDPBlock, mapStats} {
		if spec.Maps[name] == nil {
			t.Errorf("map %q missing", name)
		}
	}

	flow := spec.Maps[mapFlow]
	if flow == nil {
		return
	}
	if flow.Type != ebpf.LRUHash {
		t.Errorf("flow_map type = %s, want LRUHash", flow.Type)
	}
	if flow.KeySize != 8 {
		t.Errorf("flow_map key size = %d, want 8", flow.KeySize)
	}
	if flow.ValueSize != flowValueSize {
		t.Errorf("flow_map value size = %d, want %d", flow.ValueSize, flowValueSize)
	}
}
