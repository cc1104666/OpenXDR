package api

import (
	"encoding/json"
	"entgo.io/ent/dialect/sql"
	"github.com/google/uuid"
	"io"
	"net/http"
	"openxdr/server/ent"
	"openxdr/server/ent/group"
	"openxdr/server/internal/audit"
	"openxdr/server/internal/auth"
	"openxdr/server/internal/commandgate"
)

func mapInspectionPolicy(mux *http.ServeMux, db *ent.Client, gate *commandgate.Gate) {
	mux.HandleFunc("GET /api/inspection-policy", func(w http.ResponseWriter, r *http.Request) {
		id, err := uuid.Parse(r.URL.Query().Get("groupId"))
		if err != nil {
			http.Error(w, "groupId 必填", 400)
			return
		}
		if !requireGroup(w, r, db, id, "admin") {
			return
		}
		enabled, err := gate.InspectionEnabled(r.Context(), id)
		if err != nil {
			http.Error(w, "读取策略失败", 500)
			return
		}
		writeJSON(w, map[string]any{"enabled": enabled, "operations": commandgate.InspectionOperations()})
	})
	mux.HandleFunc("PUT /api/inspection-policy", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			GroupID uuid.UUID `json:"groupId"`
			Enabled *bool     `json:"enabled"`
		}
		d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
		d.DisallowUnknownFields()
		if d.Decode(&body) != nil || body.Enabled == nil || d.Decode(new(any)) != io.EOF {
			http.Error(w, "参数无效", 400)
			return
		}
		if !requireGroup(w, r, db, body.GroupID, "admin") {
			return
		}
		err := withTx(r, db, func(tx *ent.Tx) error {
			if _, err := tx.Group.Query().Where(group.IDEQ(body.GroupID), func(s *sql.Selector) { s.ForUpdate() }).Only(r.Context()); err != nil {
				return err
			}
			key := commandgate.InspectionSettingKey(body.GroupID)
			value, _ := json.Marshal(map[string]bool{"enabled": *body.Enabled})
			_, err := tx.Setting.Get(r.Context(), key)
			if ent.IsNotFound(err) {
				err = tx.Setting.Create().SetID(key).SetValue(value).Exec(r.Context())
			} else if err == nil {
				err = tx.Setting.UpdateOneID(key).SetValue(value).Exec(r.Context())
			}
			if err != nil {
				return err
			}
			return audit.Checked(r.Context(), tx.AuditLog.Create(), auth.From(r.Context()).Username, audit.RemoteAddr(r), "inspection_policy_updated", body.GroupID.String(), string(value))
		})
		if err != nil {
			http.Error(w, "保存策略失败", 500)
			return
		}
		w.WriteHeader(204)
	})
}
