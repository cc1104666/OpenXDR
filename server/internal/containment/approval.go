package containment

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	entcontainment "openxdr/server/ent/containment"
	"openxdr/server/ent/predicate"
	"openxdr/server/internal/audit"
	"openxdr/server/internal/cluster"
	"openxdr/server/internal/response"
)

const ProposalTTL = time.Hour

var (
	ErrApprovalUnavailable = errors.New("自主响应封禁审批未启用")
	ErrApprovalForbidden   = errors.New("当前角色无权审批该资产")
	ErrProposalClosed      = errors.New("封禁已处理或审批已过期")
	ErrApprovalBlocked     = errors.New("封禁暂不能执行")
)

func dispatchedSince(since time.Time) predicate.Containment {
	return entcontainment.Or(entcontainment.ApprovedAtGTE(since),
		entcontainment.And(entcontainment.ApprovedAtIsNil(), entcontainment.CreatedAtGTE(since)))
}

func (e *Engine) withDispatchLock(ctx context.Context, fn func() error) error {
	return cluster.WithLock(ctx, e.SQL, "containment-dispatch", fn)
}

func (e *Engine) expireProposals(ctx context.Context) error {
	now := e.now()
	return e.DB.Containment.Update().
		Where(entcontainment.StateEQ(entcontainment.StateProposed), entcontainment.CreatedAtLTE(now.Add(-ProposalTTL))).
		SetState(entcontainment.StateProposalExpired).SetEndedAt(now).Exec(ctx)
}

// ReviewBlock 先核对当前分组和权限，再原子处理提议。批准和自动处置共用熔断锁。
func (e *Engine) ReviewBlock(ctx context.Context, id uuid.UUID, actor, remote string, approve bool, canReview func(context.Context, uuid.UUID) (bool, error)) error {
	if e == nil || !e.RequireBlockApproval || !e.Hub.Enabled {
		return ErrApprovalUnavailable
	}
	return e.withDispatchLock(ctx, func() error {
		return e.reviewBlock(ctx, id, actor, remote, approve, canReview)
	})
}

func (e *Engine) reviewBlock(ctx context.Context, id uuid.UUID, actor, remote string, approve bool, canReview func(context.Context, uuid.UUID) (bool, error)) error {
	c, err := e.DB.Containment.Get(ctx, id)
	if err != nil {
		return err
	}
	allowed, err := canReview(ctx, c.AssetID)
	if err != nil {
		return err
	}
	if !allowed {
		return ErrApprovalForbidden
	}
	now := e.now()
	cutoff := now.Add(-ProposalTTL)
	if c.Kind != "block_network" || c.State != entcontainment.StateProposed || !c.CreatedAt.After(cutoff) {
		return ErrProposalClosed
	}
	tx, err := e.DB.Tx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	update := tx.Containment.Update().Where(entcontainment.IDEQ(id),
		entcontainment.StateEQ(entcontainment.StateProposed), entcontainment.CreatedAtGT(cutoff))
	if !approve {
		n, err := update.SetState(entcontainment.StateRejected).SetEndedAt(now).Save(ctx)
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrProposalClosed
		}
		if err := audit.Checked(ctx, tx.AuditLog.Create(), actor, remote, "containment_rejected", id.String(), c.Target); err != nil {
			return err
		}
		return tx.Commit()
	}
	asset, err := e.DB.Asset.Get(ctx, c.AssetID)
	if err != nil {
		return err
	}
	if (asset.GroupID == nil) != (c.GroupID == nil) || (asset.GroupID != nil && *asset.GroupID != *c.GroupID) {
		return ErrProposalClosed
	}
	target, err := e.Hub.NormalizeBlockTarget(c.Target, e.AllowEndpoints)
	if err != nil {
		return fmt.Errorf("%w：%v", ErrApprovalBlocked, err)
	}
	a := action{asset: asset, kind: c.Kind, target: c.Target, why: c.Reason}
	held, err := e.fuse(ctx, a)
	if err != nil {
		return err
	}
	if held != "" {
		return fmt.Errorf("%w：%s", ErrApprovalBlocked, held)
	}
	now = e.now()
	cmdID := initialCommandID(c.AlertID, c.Key)
	n, err := update.Where(entcontainment.CreatedAtGT(now.Add(-ProposalTTL))).
		SetState(entcontainment.StatePending).SetApprovedAt(now).
		SetExpiresAt(now.Add(e.TTL)).SetCommandID(cmdID).Save(ctx)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrProposalClosed
	}
	if err := audit.Checked(ctx, tx.AuditLog.Create(), actor, remote, "containment_approved", id.String(), target); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	dispatchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	return e.dispatch(dispatchCtx, c, a, response.Request{
		CommandID: cmdID, AssetID: asset.ID, Kind: c.Kind, Target: target,
		IncidentID: c.IncidentID, IssuedBy: actor, AllowEndpoints: e.AllowEndpoints,
		CheckGroup: true, ExpectedGroupID: c.GroupID,
	})
}
