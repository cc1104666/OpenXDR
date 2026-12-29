//go:build integration

package containment

import (
	"sync"
	"testing"
	"time"

	entcontainment "openxdr/server/ent/containment"
	"openxdr/server/internal/response"
)

func TestRuleBlockApproval(t *testing.T) {
	f := setup(t)
	host := f.host(t, "approval-host", "10.1.1.10", nil, "")
	e := f.engine(ScopeAll)
	e.RequireBlockApproval = true
	e.Verdicts.ProposalTTL = time.Hour

	propose := func(target string) {
		t.Helper()
		al := f.spray(t, host, target)
		if err := e.decide(f.ctx, al, nil, action{asset: host, kind: "block_network", target: target, role: "victim"}, f.now); err != nil {
			t.Fatal(err)
		}
	}
	propose("192.0.2.12")
	row := f.client.Containment.Query().Where(entcontainment.TargetEQ("192.0.2.12")).OnlyX(f.ctx)
	if row.State != entcontainment.StateProposed || row.CommandID != nil || len(f.received(host.Hostname)) != 0 {
		t.Fatalf("规则命中后应等待审批: %+v", row)
	}
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() { _, _ = e.Approve(f.ctx, row, "admin") })
	}
	wg.Wait()
	if got := len(f.received(host.Hostname)); got != 1 {
		t.Fatalf("并发批准应只下发一次，实际 %d 次", got)
	}
	row = f.client.Containment.GetX(f.ctx, row.ID)
	if row.ApprovedAt == nil || row.ExpiresAt == nil || !row.ExpiresAt.Equal(f.now.Add(e.TTL)) {
		t.Fatalf("租约应从审批时间起算: %+v", row)
	}

	propose("198.51.100.10")
	protected := f.client.Containment.Query().Where(entcontainment.TargetEQ("198.51.100.10")).OnlyX(f.ctx)
	networks, err := response.ParseManagementNetworks("198.51.100.0/24")
	if err != nil {
		t.Fatal(err)
	}
	f.hub.ManagementNetworks = networks
	decided, err := e.Approve(f.ctx, protected, "admin")
	if err != nil || decided.State != entcontainment.StateSkipped || len(f.received(host.Hostname)) != 0 {
		t.Fatalf("审批时必须重查 SSH 管理网段: %+v / %v", decided, err)
	}
}
