//go:build integration

package containment

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	entcontainment "openxdr/server/ent/containment"
	"openxdr/server/internal/response"
)

func TestBlockApproval(t *testing.T) {
	f := setup(t)
	host := f.host(t, "approval-host", "10.1.1.10", nil, "")
	e := f.engine(ScopeAll)
	e.RequireBlockApproval = true
	allowed := func(context.Context, uuid.UUID) (bool, error) { return true, nil }
	denied := func(context.Context, uuid.UUID) (bool, error) { return false, nil }
	propose := func(target string) uuid.UUID {
		al := f.spray(t, host, target)
		if err := e.decide(f.ctx, al, nil, action{asset: host, kind: "block_network", target: target, role: "victim"}, f.now); err != nil {
			t.Fatal(err)
		}
		row := f.client.Containment.Query().Where(entcontainment.AlertIDEQ(al.ID)).OnlyX(f.ctx)
		if row.State != entcontainment.StateProposed || row.ExpiresAt != nil || row.CommandID != nil {
			t.Fatalf("提议不应生成指令或租约: %+v", row)
		}
		return row.ID
	}

	id := propose("192.0.2.12")
	if err := e.ReviewBlock(f.ctx, id, "viewer", "127.0.0.1", true, denied); !errors.Is(err, ErrApprovalForbidden) {
		t.Fatalf("无权限批准: %v", err)
	}
	if got := len(f.received(host.Hostname)); got != 0 {
		t.Fatalf("批准前收到 %d 条指令", got)
	}
	f.now = f.now.Add(10 * time.Minute)
	results := make(chan error, 2)
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			results <- e.ReviewBlock(f.ctx, id, "admin", "127.0.0.1", true, allowed)
		})
	}
	wg.Wait()
	first, second := <-results, <-results
	if !((first == nil && errors.Is(second, ErrProposalClosed)) || (second == nil && errors.Is(first, ErrProposalClosed))) {
		t.Fatalf("并发审批应只有一次成功: %v / %v", first, second)
	}
	if got := len(f.received(host.Hostname)); got != 1 {
		t.Fatalf("批准后收到 %d 条指令，预期 1 条", got)
	}
	row := f.client.Containment.GetX(f.ctx, id)
	if row.State != entcontainment.StateActive || row.ExpiresAt == nil || !row.ExpiresAt.Equal(f.now.Add(e.TTL)) {
		t.Fatalf("封禁租约应从批准时起算: %+v", row)
	}
	if n := f.client.Command.Query().CountX(f.ctx); n != 1 {
		t.Fatalf("命令数: %d", n)
	}

	rejected := propose("192.0.2.13")
	if err := e.ReviewBlock(f.ctx, rejected, "admin", "127.0.0.1", false, allowed); err != nil {
		t.Fatal(err)
	}
	if row := f.client.Containment.GetX(f.ctx, rejected); row.State != entcontainment.StateRejected || row.CommandID != nil {
		t.Fatalf("拒绝后不应生成指令: %+v", row)
	}

	protected := propose("198.51.100.10")
	networks, err := response.ParseManagementNetworks("198.51.100.0/24")
	if err != nil {
		t.Fatal(err)
	}
	f.hub.ManagementNetworks = networks
	if err := e.ReviewBlock(f.ctx, protected, "admin", "127.0.0.1", true, allowed); !errors.Is(err, ErrApprovalBlocked) {
		t.Fatalf("批准时应重新检查管理网段: %v", err)
	}
	if _, err := f.hub.Issue(f.ctx, response.Request{AssetID: host.ID, Kind: "block_network", Target: "::ffff:198.51.100.10"}); err == nil {
		t.Fatal("管理地址被直接下发")
	}

	expired := propose("203.0.113.12")
	f.now = f.now.Add(ProposalTTL)
	if err := e.ReviewBlock(f.ctx, expired, "admin", "127.0.0.1", true, allowed); !errors.Is(err, ErrProposalClosed) {
		t.Fatalf("截止时应拒绝批准: %v", err)
	}
	if err := e.expireProposals(f.ctx); err != nil {
		t.Fatal(err)
	}
	if row := f.client.Containment.GetX(f.ctx, expired); row.State != entcontainment.StateProposalExpired || row.CommandID != nil {
		t.Fatalf("过期后不应生成指令: %+v", row)
	}
	if got := len(f.received(host.Hostname)); got != 0 {
		t.Fatalf("拒绝、过期及受保护目标合计收到 %d 条指令", got)
	}
}
