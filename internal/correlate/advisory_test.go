package correlate

import "testing"

func TestPacketAdvisoryCannotCorroborateOrAuthorizeResponse(t *testing.T) {
	const peer = "192.0.2.16"
	advisory := Signal{
		Layer: LayerNetwork, Class: "netscan.packet.ack-scan", Score: 6, Peers: []string{peer},
		Advisory: true, Live: true, Definitive: true,
	}
	external := Signal{Layer: LayerExternal, Host: "sensor", Class: "firewall", Score: 9, Peers: []string{peer}}
	incidents := Build([]Signal{advisory, external})
	if len(incidents) != 2 {
		t.Fatalf("advisory joined other evidence: %+v", incidents)
	}
	for _, inc := range incidents {
		if inc.Confirmed {
			t.Fatalf("advisory or external evidence confirmed a local action: %+v", inc)
		}
	}
	plan := PlanFor(Incident{Confirmed: true, Signals: []Signal{advisory, external}})
	if len(plan.Block) != 0 || len(plan.Stop) != 0 || len(plan.Quarantine) != 0 {
		t.Fatalf("advisory authorized a response: %+v", plan)
	}

	// Independent non-advisory evidence can still confirm a real connection.
	connection := Signal{Layer: LayerNetwork, Class: "netscan.egress.watchlist", Score: 6, Peers: []string{peer}}
	incidents = Build([]Signal{advisory, external, connection})
	if len(incidents) != 2 || !incidents[0].Confirmed || len(PlanFor(incidents[0]).Block) != 1 {
		t.Fatalf("legitimate corroboration was lost: %+v", incidents)
	}
}
