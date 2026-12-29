//go:build integration

package commandgate

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"openxdr/server/ent"
	"openxdr/server/ent/commandpolicy"
	"openxdr/server/internal/response"
)

func TestInspectionSharedGroupCatalogAndNewAssets(t *testing.T) {
	for _, system := range []bool{false, true} {
		f := inspectionFixture(t)
		var notified atomic.Int32
		f.gate.Notify = func(context.Context, string, string, string) error { notified.Add(1); return nil }
		if system {
			s := f.db.AgentSession.Create().SetKind("task").SetGroupID(f.req.GroupID).SetInitiator(SystemActor).SetModel("test").SaveX(f.ctx)
			f.req.System = true
			f.req.SessionID = &s.ID
		}
		assets := []*ent.Asset{f.db.Asset.GetX(f.ctx, f.req.Command.AssetID)}
		// 策略已开启后加入的资产，无须额外配置或批准。
		for _, osName := range []string{"linux", "windows"} {
			agent := uuid.New()
			a := f.db.Asset.Create().SetHostname("joined-" + osName).SetOs(osName).SetAgentID(agent).SetGroupID(f.req.GroupID).SaveX(f.ctx)
			ch := f.gate.Hub.Attach(agent)
			t.Cleanup(func() { f.gate.Hub.Detach(agent, ch) })
			assets = append(assets, a)
			for _, op := range InspectionOperations() {
				req := f.req
				req.Command = response.Request{AssetID: a.ID}
				c, err := f.gate.IssueInspection(f.ctx, req, op)
				if err != nil || c == nil {
					t.Fatalf("同组 %s/%s 未自动执行: %v", osName, op, err)
				}
				select {
				case wire := <-ch:
					if wire.TimeoutMs != 15000 {
						t.Fatal("超时不固定")
					}
				case <-time.After(time.Second):
					t.Fatal("未下发固定模板")
				}
			}
		}
		if f.db.Approval.Query().CountX(f.ctx) != 0 || notified.Load() != 0 {
			t.Fatal("固定模板产生了审批/通知")
		}
		if f.db.AuditLog.Query().CountX(f.ctx) < 18 {
			t.Fatal("缺少审计记录")
		}
		moved := assets[1]
		other := f.db.Group.Create().SetName("other").SaveX(f.ctx)
		f.db.Asset.UpdateOneID(moved.ID).SetGroupID(other.ID).ExecX(f.ctx)
		req := f.req
		req.Command = response.Request{AssetID: moved.ID}
		if _, err := f.gate.IssueInspection(f.ctx, req, "host"); err == nil {
			t.Fatal("原组策略越权到已移出资产")
		}
		if f.db.Approval.Query().CountX(f.ctx) != 0 || notified.Load() != 0 {
			t.Fatal("越权请求不应通知")
		}
	}
}

func TestExtendedInspectionCustomDenyStillRequiresApproval(t *testing.T) {
	f := inspectionFixture(t)
	f.gate.ApprovalTimeout = 30 * time.Millisecond
	f.db.CommandPolicy.Create().SetGroupID(f.req.GroupID).SetOrigin(commandpolicy.OriginAi).SetMode(commandpolicy.ModeDeny).SetPattern("uname").ExecX(f.ctx)
	if _, err := f.gate.IssueInspection(f.ctx, f.req, "host"); err == nil {
		t.Fatal("绕过自定义高风险名单")
	}
	if f.db.Approval.Query().CountX(f.ctx) != 1 {
		t.Fatal("缺少审批")
	}
	assertNoCommand(t, f)
}
