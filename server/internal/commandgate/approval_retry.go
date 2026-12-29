package commandgate

import (
	"context"
	"entgo.io/ent/dialect/sql"
	"fmt"
	"openxdr/server/ent"
	"openxdr/server/ent/agentsession"
	"openxdr/server/ent/approval"
	"time"
)

// createApproval 用数据库行锁串行化同一会话的申请，跨进程/节点也不重复通知。
// 同一主机有待处理申请，或本轮曾过期/驳回/取消，均要求用户下一轮再发起。
// 已消费审批不会复用；后续独立命令仍需自己的审批。
func (g *Gate) createApproval(ctx context.Context, req Request, actor string, expires time.Time) (*ent.Approval, error) {
	if !g.ManualShellApproval {
		return g.DB.Approval.Create().SetGroupID(req.GroupID).SetNillableSessionID(req.SessionID).
			SetAssetID(req.Command.AssetID).SetRequestedBy(actor).SetOrigin(approval.Origin(req.Origin)).
			SetCmd(*req.Command.Cmd).SetTimeoutMs(req.Command.TimeoutMS).SetExpiresAt(expires).Save(ctx)
	}
	tx, err := g.DB.Tx(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if req.Origin == "ai" && req.SessionID != nil {
		session, err := tx.AgentSession.Query().Where(agentsession.IDEQ(*req.SessionID), func(s *sql.Selector) { s.ForUpdate() }).Only(ctx)
		if err != nil {
			return nil, err
		}
		// 服务异常退出遗留的申请先按期限失效，下一轮可重新申请。
		_, err = tx.Approval.Update().Where(approval.SessionIDEQ(*req.SessionID), approval.StatusIn(approval.StatusPending, approval.StatusApproved), approval.ExpiresAtLTE(time.Now())).SetStatus(approval.StatusExpired).Save(ctx)
		if err != nil {
			return nil, err
		}
		since := req.ApprovalSince
		if since.IsZero() {
			since = session.CreatedAt
		}
		previous, err := tx.Approval.Query().Where(approval.SessionIDEQ(*req.SessionID), approval.AssetIDEQ(req.Command.AssetID),
			approval.Or(approval.StatusIn(approval.StatusPending, approval.StatusApproved),
				approval.And(approval.CreatedAtGTE(since), approval.StatusIn(approval.StatusExpired, approval.StatusRejected, approval.StatusCancelled)))).
			Order(ent.Desc(approval.FieldCreatedAt)).First(ctx)
		if err == nil {
			return nil, fmt.Errorf("已有审批 %s（%s）；本轮停止对此主机申请其他 Shell 命令，不重试、不改写。待处理请在审批中心处理；已结束需用户下一轮明确发起。未创建新审批、未再次通知、未执行", previous.ID, previous.Status)
		}
		if !ent.IsNotFound(err) {
			return nil, err
		}
	}
	a, err := tx.Approval.Create().SetGroupID(req.GroupID).SetNillableSessionID(req.SessionID).
		SetAssetID(req.Command.AssetID).SetRequestedBy(actor).SetOrigin(approval.Origin(req.Origin)).
		SetCmd(*req.Command.Cmd).SetTimeoutMs(req.Command.TimeoutMS).SetExpiresAt(expires).Save(ctx)
	if err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return a.Unwrap(), nil
}
