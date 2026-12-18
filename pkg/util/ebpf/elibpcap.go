//go:build dynamic

package ebpf

import (
	"fmt"

	"github.com/cilium/ebpf"
	manager "github.com/gojue/ebpfmanager"
	"github.com/google/gopacket/layers"
	"github.com/jschwinger233/elibpcap"
)

func injectPcapFilter(progSpec *ebpf.ProgramSpec, pcapFilter string, l2 bool) (*ebpf.ProgramSpec, error) {
	if pcapFilter == "" {
		return progSpec, nil
	}

	var err error
	progSpec.Instructions, err = elibpcap.Inject(pcapFilter, progSpec.Instructions, elibpcap.Options{
		AtBpf2Bpf: "filter_pcap_ebpf_l2",
		L2Skb:     l2,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to inject pcap filter: %w", err)
	}

	return progSpec, nil
}

// PrepareInsnPatchers retains the Ethernet default for existing callers.
func PrepareInsnPatchers(_ *manager.Manager, ebpfFuncs []string, pcapFilter string) []manager.InstructionPatcherFunc {
	return PrepareInsnPatchersForLinkType(ebpfFuncs, pcapFilter, layers.LinkTypeEthernet)
}

// PrepareInsnPatchersForLinkType compiles filters for the framing exposed by TC.
func PrepareInsnPatchersForLinkType(ebpfFuncs []string, pcapFilter string, link layers.LinkType) []manager.InstructionPatcherFunc {
	preparePatcher := func(ebpfFunc string) manager.InstructionPatcherFunc {
		return func(m *manager.Manager) error {
			progSpecs, ok, err := m.GetProgramSpec(manager.ProbeIdentificationPair{EbpfFuncName: ebpfFunc})
			if err != nil || !ok || len(progSpecs) == 0 {
				return fmt.Errorf("failed to get program spec for %s: %w", ebpfFunc, err)
			}

			for _, progSpec := range progSpecs {
				_, err = injectPcapFilter(progSpec, pcapFilter, link == layers.LinkTypeEthernet)
				if err != nil {
					return fmt.Errorf("failed to inject pcap filter for %s: %w", ebpfFunc, err)
				}
			}

			return nil
		}
	}

	insnPatchers := make([]manager.InstructionPatcherFunc, 0, len(ebpfFuncs))
	for _, ebpfFunc := range ebpfFuncs {
		fn := ebpfFunc
		insnPatchers = append(insnPatchers, preparePatcher(fn))
	}

	return insnPatchers
}
