//go:build integration

package commandgate

import (
	"context"
	"encoding/json"
	"openxdr/server/ent/approval"
	"openxdr/server/ent/commandpolicy"
	"openxdr/server/ent/groupmember"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func inspectionFixture(t *testing.T) fixture {
	f := setup(t)
	a := f.db.Asset.UpdateOneID(f.req.Command.AssetID).SetOs("linux").SaveX(f.ctx)
	_ = a
	s := f.db.AgentSession.Create().SetKind("chat").SetGroupID(f.req.GroupID).SetInitiator("analyst").SetModel("test").SaveX(f.ctx)
	f.req.SessionID = &s.ID
	f.gate.ManualShellApproval = true
	f.db.Setting.Create().SetID(InspectionSettingKey(f.req.GroupID)).SetValue(json.RawMessage(`{"enabled":true}`)).ExecX(f.ctx)
	return f
}

func TestInspectionBoundary(t *testing.T) {
	for _, mode := range []string{"linux", "windows", "disabled", "response_off", "unknown_operation", "unknown_os", "cross_group", "viewer", "deny", "shell_test", "shell_restart", "shell_write", "shell_unknown", "shell_readonly"} {
		t.Run(mode, func(t *testing.T) {
			f := inspectionFixture(t)
			f.gate.ApprovalTimeout = 40 * time.Millisecond
			operation := "disk"
			wantAuto := mode == "linux" || mode == "windows"
			wantApproval := false
			switch mode {
			case "windows":
				f.db.Asset.UpdateOneID(f.req.Command.AssetID).SetOs("windows").ExecX(f.ctx)
			case "disabled":
				f.db.Setting.UpdateOneID(InspectionSettingKey(f.req.GroupID)).SetValue(json.RawMessage(`{"enabled":false}`)).ExecX(f.ctx)
				wantApproval = true
			case "response_off":
				f.gate.Hub.Enabled = false
			case "unknown_operation":
				operation = "disk; reboot"
			case "unknown_os":
				f.db.Asset.UpdateOneID(f.req.Command.AssetID).SetOs("unknown").ExecX(f.ctx)
			case "cross_group":
				f.db.Asset.UpdateOneID(f.req.Command.AssetID).ClearGroupID().ExecX(f.ctx)
			case "viewer":
				f.db.GroupMember.Update().Where(groupmember.UserIDEQ(f.req.UserID)).SetRole("viewer").ExecX(f.ctx)
			case "deny":
				f.db.CommandPolicy.Create().SetGroupID(f.req.GroupID).SetOrigin(commandpolicy.OriginAi).SetMode(commandpolicy.ModeDeny).SetPattern("df").ExecX(f.ctx)
				wantApproval = true
			}
			var err error
			if strings.HasPrefix(mode, "shell_") {
				cmd := map[string]string{"shell_test": "go test ./...", "shell_restart": "docker restart app", "shell_write": "touch /tmp/a", "shell_unknown": "unknown-tool", "shell_readonly": "/usr/bin/df -P -l"}[mode]
				f.req.Command.Cmd = &cmd
				_, err = f.gate.Issue(f.ctx, f.req)
				wantApproval = true
			} else {
				_, err = f.gate.IssueInspection(f.ctx, f.req, operation)
			}
			n := f.db.Approval.Query().CountX(f.ctx)
			if wantAuto {
				if err != nil || n != 0 {
					t.Fatalf("固定查询未自动下发: %v,审批 %d", err, n)
				}
				select {
				case cmd := <-f.ch:
					if cmd.TimeoutMs != 15000 {
						t.Fatal("超时未固定")
					}
				case <-time.After(time.Second):
					t.Fatal("未下发")
				}
			} else {
				if err == nil {
					t.Fatal("应阻止自动执行")
				}
				assertNoCommand(t, f)
				if wantApproval && n != 1 {
					t.Fatalf("任意命令或关闭开关应审批: %d", n)
				}
				if !wantApproval && n != 0 {
					t.Fatalf("无权限请求不应创建审批: %d", n)
				}
			}
		})
	}
}

func TestConcurrentApprovalRetryAndNextHumanTurn(t *testing.T) {
	f := inspectionFixture(t)
	var notified atomic.Int32
	f.gate.Notify = func(context.Context, string, string, string) error { notified.Add(1); return nil }
	f.gate.ApprovalTimeout = 300 * time.Millisecond
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			req := f.req
			cmd := strings.Repeat(" ", i) + "go test ./..."
			req.Command.Cmd = &cmd
			if _, err := f.gate.Issue(f.ctx, req); err == nil {
				t.Error("未批准却执行")
			}
		}(i)
	}
	wg.Wait()
	if n := f.db.Approval.Query().CountX(f.ctx); n != 1 || notified.Load() != 1 {
		t.Fatalf("重复审批或通知: %d %d", n, notified.Load())
	}
	// 不同写法在同一轮过期后仍不能提交；拒绝与取消也一样。
	row := f.db.Approval.Query().OnlyX(f.ctx)
	for _, status := range []approval.Status{approval.StatusExpired, approval.StatusRejected, approval.StatusCancelled} {
		f.db.Approval.UpdateOne(row).SetStatus(status).ExecX(f.ctx)
		cmd := "sh -c 'go test -c'"
		f.req.Command.Cmd = &cmd
		if _, err := f.gate.Issue(f.ctx, f.req); err == nil || !strings.Contains(err.Error(), "未再次通知") {
			t.Fatalf("应阻止改写重试: %v", err)
		}
	}
	assertNoCommand(t, f)
	// 新的人类输入在服务端设置新的本轮起点，重新申请而非复用旧批准。
	f.req.ApprovalSince = time.Now()
	f.gate.ApprovalTimeout = 40 * time.Millisecond
	_, _ = f.gate.Issue(f.ctx, f.req)
	if n := f.db.Approval.Query().CountX(f.ctx); n != 2 || notified.Load() != 2 {
		t.Fatalf("新一轮未创建独立审批: %d %d", n, notified.Load())
	}
	assertNoCommand(t, f)
}
