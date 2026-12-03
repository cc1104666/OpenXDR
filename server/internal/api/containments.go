package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	entasset "openxdr/server/ent/asset"
	entcommand "openxdr/server/ent/command"
	entcontainment "openxdr/server/ent/containment"
	"openxdr/server/internal/audit"
	"openxdr/server/internal/auth"
	"openxdr/server/internal/containment"
	"openxdr/server/internal/response"
)

// Containments 自主响应的决策记录、熔断状态与人工解除。engine 为 nil 表示未开启（记录照样可查、可解除）
func Containments(db *ent.Client, hub *response.Hub, engine *containment.Engine) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/containments", listContainments(db, engine))
	mux.HandleFunc("GET /api/containments/status", containmentStatus(db, engine))
	mux.HandleFunc("POST /api/containments/{id}/lift", liftContainment(db, hub))
	mux.HandleFunc("POST /api/containments/{id}/review", reviewContainment(db, engine))
	return mux
}

type containmentRow struct {
	ID             uuid.UUID  `json:"id"`
	CreatedAt      time.Time  `json:"createdAt"`
	AssetID        uuid.UUID  `json:"assetId"`
	AssetHostname  string     `json:"assetHostname"`
	Kind           string     `json:"kind"`
	Target         string     `json:"target"`
	PID            uint32     `json:"pid,omitempty"`
	Signal         string     `json:"signal"`
	AlertID        uuid.UUID  `json:"alertId"`
	IncidentID     *uuid.UUID `json:"incidentId"`
	SourceHostname string     `json:"sourceHostname,omitempty"`
	Role           string     `json:"role"`
	State          string     `json:"state"`
	Reason         string     `json:"reason"`
	CommandID      *uuid.UUID `json:"commandId"`
	CommandStatus  string     `json:"commandStatus,omitempty"`
	CommandDetail  string     `json:"commandDetail,omitempty"`
	LiftStatus     string     `json:"liftStatus,omitempty"`
	ExpiresAt      *time.Time `json:"expiresAt"`
	EndedAt        *time.Time `json:"endedAt"`
	LiftedBy       *string    `json:"liftedBy"`
	Liftable       bool       `json:"liftable"`
	Reviewable     bool       `json:"reviewable"`
	ReviewDeadline *time.Time `json:"reviewDeadline,omitempty"`
}

// listContainments 决策记录，按组可见；来源主机在别组时不给主机名
func listContainments(db *ent.Client, engine *containment.Engine) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s, ok := requireScope(w, r, db, "viewer")
		if !ok {
			return
		}
		q := db.Containment.Query()
		if !s.all {
			q.Where(entcontainment.AssetIDIn(s.assets...))
		}
		if v := r.URL.Query().Get("state"); v != "" {
			var states []entcontainment.State
			for _, st := range strings.Split(v, ",") {
				if entcontainment.StateValidator(entcontainment.State(st)) != nil {
					http.Error(w, "无效的 state", http.StatusBadRequest)
					return
				}
				states = append(states, entcontainment.State(st))
			}
			q.Where(entcontainment.StateIn(states...))
		}
		if v := r.URL.Query().Get("assetId"); v != "" {
			id, err := uuid.Parse(v)
			if err != nil {
				http.Error(w, "无效的 assetId", http.StatusBadRequest)
				return
			}
			q.Where(entcontainment.AssetIDEQ(id))
		}
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		size, _ := strconv.Atoi(r.URL.Query().Get("pageSize"))
		page, size = max(page, 1), min(max(size, 1), 100)
		if r.URL.Query().Get("pageSize") == "" {
			size = 20
		}
		total, err := q.Clone().Count(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		rows, err := q.Order(ent.Desc(entcontainment.FieldCreatedAt)).Offset((page - 1) * size).Limit(size).All(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		out, err := containmentRows(r, db, s, rows)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if engine != nil && engine.RequireBlockApproval && hasBlockProposals(out) {
			admin, ok := requireScope(w, r, db, "admin")
			if !ok {
				return
			}
			for i, row := range out {
				out[i].Reviewable = row.ReviewDeadline != nil && row.ReviewDeadline.After(time.Now()) && admin.has(row.AssetID)
			}
		}
		writeJSON(w, map[string]any{"items": out, "total": total})
	}
}

func hasBlockProposals(rows []containmentRow) bool {
	for _, row := range rows {
		if row.ReviewDeadline != nil {
			return true
		}
	}
	return false
}

func containmentRows(r *http.Request, db *ent.Client, s scope, rows []*ent.Containment) ([]containmentRow, error) {
	var assetIDs, commandIDs []uuid.UUID
	for _, c := range rows {
		assetIDs = append(assetIDs, c.AssetID)
		if c.SourceAssetID != nil {
			assetIDs = append(assetIDs, *c.SourceAssetID)
		}
		for _, id := range []*uuid.UUID{c.CommandID, c.LiftCommandID} {
			if id != nil {
				commandIDs = append(commandIDs, *id)
			}
		}
	}
	assets, err := db.Asset.Query().Where(entasset.IDIn(assetIDs...)).Select(entasset.FieldID, entasset.FieldHostname).All(r.Context())
	if err != nil {
		return nil, err
	}
	names := map[uuid.UUID]string{}
	for _, a := range assets {
		names[a.ID] = a.Hostname
	}
	cmds, err := db.Command.Query().Where(entcommand.IDIn(commandIDs...)).
		Select(entcommand.FieldID, entcommand.FieldStatus, entcommand.FieldDetail).All(r.Context())
	if err != nil {
		return nil, err
	}
	byID := map[uuid.UUID]*ent.Command{}
	for _, c := range cmds {
		byID[c.ID] = c
	}
	out := make([]containmentRow, len(rows))
	for i, c := range rows {
		row := containmentRow{ID: c.ID, CreatedAt: c.CreatedAt, AssetID: c.AssetID, AssetHostname: names[c.AssetID],
			Kind: c.Kind, Target: c.Target, PID: c.Pid, Signal: c.Signal, AlertID: c.AlertID, IncidentID: c.IncidentID,
			Role: string(c.Role), State: string(c.State), Reason: c.Reason, CommandID: c.CommandID,
			ExpiresAt: c.ExpiresAt, EndedAt: c.EndedAt, LiftedBy: c.LiftedBy, Liftable: containment.Liftable(c)}
		if c.State == entcontainment.StateProposed {
			deadline := c.CreatedAt.Add(containment.ProposalTTL)
			row.ReviewDeadline = &deadline
		}
		if c.SourceAssetID != nil && s.has(*c.SourceAssetID) {
			row.SourceHostname = names[*c.SourceAssetID]
		}
		if cmd := byID[ptrID(c.CommandID)]; cmd != nil {
			row.CommandStatus = cmd.Status
			if cmd.Detail != nil {
				row.CommandDetail = *cmd.Detail
			}
		}
		if cmd := byID[ptrID(c.LiftCommandID)]; cmd != nil {
			row.LiftStatus = cmd.Status
		}
		out[i] = row
	}
	return out, nil
}

func reviewContainment(db *ent.Client, engine *containment.Engine) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := uuid.Parse(r.PathValue("id"))
		if err != nil {
			http.Error(w, "无效的处置 ID", http.StatusBadRequest)
			return
		}
		var body struct {
			Approve *bool `json:"approve"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body) != nil || body.Approve == nil {
			http.Error(w, "请求无效", http.StatusBadRequest)
			return
		}
		err = engine.ReviewBlock(r.Context(), id, auth.From(r.Context()).Username, audit.RemoteAddr(r), *body.Approve, func(ctx context.Context, assetID uuid.UUID) (bool, error) {
			s, err := scopeOf(ctx, db, "admin")
			return s.has(assetID), err
		})
		switch {
		case err == nil:
			w.WriteHeader(http.StatusNoContent)
		case ent.IsNotFound(err):
			http.NotFound(w, r)
		case errors.Is(err, containment.ErrApprovalForbidden):
			deny(w, r, "admin")
		case errors.Is(err, containment.ErrProposalClosed), errors.Is(err, containment.ErrApprovalUnavailable), errors.Is(err, containment.ErrApprovalBlocked):
			http.Error(w, err.Error(), http.StatusConflict)
		default:
			http.Error(w, "处理封禁审批失败", http.StatusInternalServerError)
		}
	}
}

func ptrID(id *uuid.UUID) uuid.UUID {
	if id == nil {
		return uuid.Nil
	}
	return *id
}

// containmentStatus 开关、范围与熔断计数。熔断是全局的，任何登录用户都能看
func containmentStatus(db *ent.Client, engine *containment.Engine) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		st, err := containment.StatusOf(r.Context(), db, engine)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, st)
	}
}

// liftContainment 组 analyst 人工解除或恢复一条处置；解除时间之前的证据不再触发同一处置
func liftContainment(db *ent.Client, hub *response.Hub) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, ok := getByPath(w, r, "id", "containment", db.Containment.Get)
		if !ok || !assetInScope(w, r, db, c.AssetID, "analyst") {
			return
		}
		var body struct {
			Reason string `json:"reason"`
		}
		if r.ContentLength != 0 && json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body) != nil {
			http.Error(w, "请求无效", http.StatusBadRequest)
			return
		}
		actor := auth.From(r.Context()).Username
		lifted, err := containment.Lift(r.Context(), db, hub, c, actor, strings.TrimSpace(body.Reason))
		if errors.Is(err, containment.ErrNotLiftable) {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		audit.Log(r.Context(), db, r, "containment_lifted", c.ID.String(), c.Kind+" "+c.Target+" "+strings.TrimSpace(body.Reason))
		s, _ := scopeOf(r.Context(), db, "viewer")
		rows, err := containmentRows(r, db, s, []*ent.Containment{lifted})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, rows[0])
	}
}
