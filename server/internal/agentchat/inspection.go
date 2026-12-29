package agentchat

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/google/uuid"
	"io"
	"openxdr/server/ent"
	"openxdr/server/internal/commandgate"
	"openxdr/server/internal/piruntime"
	"openxdr/server/internal/response"
)

var inspectionTool = piruntime.Tool{Name: "inspect", Description: "固定只读查询：disk 本地磁盘空间；memory 内存；uptime 运行时长/启动时间；processes 进程摘要（不含命令行）；host 主机/系统/时钟；accounts 本地账号、管理组和权限概况（不含密码，不等同完整权限审计）；ports 监听端口；services 服务状态；containers 本机 Docker 状态/重启次数/OOM（不含环境变量）。同组现有及新加入资产共享，无须逐台开通。仅组管理员开启后免逐次审批；不可传入命令、路径或额外参数。失败后报告原因，不自动安装工具或改用 exec 重试。", Parameters: json.RawMessage(`{"type":"object","properties":{"host":{"type":"string","format":"uuid"},"operation":{"type":"string","enum":["disk","memory","uptime","processes","host","accounts","ports","services","containers"]}},"required":["host","operation"],"additionalProperties":false}`)}

func (s *Service) inspectHost(ctx context.Context, session *ent.AgentSession, who commandgate.Request, args json.RawMessage) (string, error) {
	var body struct {
		Host      uuid.UUID `json:"host"`
		Operation string    `json:"operation"`
	}
	decoder := json.NewDecoder(bytes.NewReader(args))
	decoder.DisallowUnknownFields()
	if len(args) > 512 || decoder.Decode(&body) != nil || body.Host == uuid.Nil || decoder.Decode(new(any)) != io.EOF {
		return "", errors.New("只读查询仅接受 host UUID 与固定 operation")
	}
	who.GroupID, who.SessionID, who.Origin = session.GroupID, &session.ID, "ai"
	incident, err := s.commandIncident(ctx, session, body.Host)
	if err != nil {
		return "", err
	}
	who.Command = response.Request{AssetID: body.Host, IncidentID: incident}
	cmd, err := s.Gate.IssueInspection(ctx, who, body.Operation)
	if err != nil {
		return "", err
	}
	return s.waitCommand(ctx, cmd, 15)
}
