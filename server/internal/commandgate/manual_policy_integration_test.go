//go:build integration

package commandgate

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"openxdr/server/ent/commandpolicy"
)

// 同步上游后不能让只读分类、空名单、系统身份或模型审计绕过本地人工审批策略。
func TestManualPolicyNeverDelegatesFreeShell(t *testing.T) {
	for _, system := range []bool{false, true} {
		t.Run(map[bool]string{false: "会话", true: "系统任务"}[system], func(t *testing.T) {
			f := setup(t)
			f.gate.ManualShellApproval = true
			f.db.CommandPolicy.Delete().Where(commandpolicy.GroupIDEQ(f.req.GroupID)).ExecX(f.ctx)
			f.req.Command.Cmd = new("uptime")
			f.req.PreferReviewer = true
			if system {
				s := f.db.AgentSession.Create().SetKind("task").SetGroupID(f.req.GroupID).SetInitiator(SystemActor).SetModel("test").SaveX(f.ctx)
				f.req.System, f.req.SessionID = true, &s.ID
			}
			var reviewed atomic.Bool
			f.gate.Reviewer = func(context.Context, Request) (bool, string, error) {
				reviewed.Store(true)
				return true, "不应被调用", nil
			}
			ctx, cancel := context.WithCancel(f.ctx)
			done := make(chan error, 1)
			go func() { _, err := f.gate.Issue(ctx, f.req); done <- err }()
			waitApproval(t, f)
			assertNoCommand(t, f)
			cancel()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("没有人工批准却执行了自由命令")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("取消后未结束")
			}
			if reviewed.Load() {
				t.Fatal("人工策略不应交给模型审计")
			}
		})
	}
}
