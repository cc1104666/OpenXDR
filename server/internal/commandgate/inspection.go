package commandgate

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/google/uuid"
	"openxdr/server/ent"
	"openxdr/server/internal/response"
)

// InspectionSettingKey 按组单独开启，默认关闭；不接受自定义模板、参数或路径。
func InspectionSettingKey(group uuid.UUID) string { return "command_inspection:" + group.String() }
func (g *Gate) InspectionEnabled(ctx context.Context, group uuid.UUID) (bool, error) {
	row, err := g.DB.Setting.Get(ctx, InspectionSettingKey(group))
	if ent.IsNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var value struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.Unmarshal(row.Value, &value); err != nil {
		return false, err
	}
	return value.Enabled, nil
}

// InspectionOperations 返回固定目录的副本，同组所有资产共享策略。
func InspectionOperations() []string {
	return []string{"disk", "memory", "uptime", "processes", "host", "accounts", "ports", "services", "containers"}
}

// inspectionCommand 不插入模型提供的命令、路径或参数。
func inspectionCommand(os, operation string) (string, error) {
	linux := map[string]string{
		"host":       "/usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C /bin/sh -c 'set -eu\n/usr/bin/hostname\n/usr/bin/uname -srmo\n/usr/bin/date -u +%Y-%m-%dT%H:%M:%SZ\n/usr/bin/cat /proc/uptime\nif [ -r /etc/os-release ]; then /usr/bin/cat /etc/os-release; fi'",
		"accounts":   "/usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C /bin/sh -c 'set -eu\n/usr/bin/printf '\"'\"'LOCAL_ACCOUNTS name:uid:gid:home:shell\\n'\"'\"'\n/usr/bin/awk -F: '\"'\"'{print $1 \":\" $3 \":\" $4 \":\" $6 \":\" $7}'\"'\"' /etc/passwd\n/usr/bin/printf '\"'\"'LOCAL_ADMIN_GROUPS name:gid:members\\n'\"'\"'\n/usr/bin/awk -F: '\"'\"'$1 == \"sudo\" || $1 == \"wheel\" || $3 == 0 {print $1 \":\" $3 \":\" $4}'\"'\"' /etc/group\n/usr/bin/printf '\"'\"'PERMISSIONS_ONLY (no password hashes or sudoers contents)\\n'\"'\"'\nfor p in /etc/passwd /etc/group /etc/sudoers /etc/sudoers.d; do\n if [ -e \"$p\" ]; then /usr/bin/stat -c '\"'\"'%a %U:%G %n'\"'\"' -- \"$p\"; fi\ndone'",
		"ports":      "/usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C /bin/sh -c 'set -eu\nif [ -x /usr/bin/ss ]; then exec /usr/bin/ss -H -lntup; fi\nif [ -x /usr/sbin/ss ]; then exec /usr/sbin/ss -H -lntup; fi\nif [ -x /bin/ss ]; then exec /bin/ss -H -lntup; fi\necho '\"'\"'UNAVAILABLE: ss is not installed in a supported system path'\"'\"' >&2\nexit 69'",
		"services":   "/usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C /bin/sh -c 'set -eu\nif [ ! -d /run/systemd/system ]; then echo '\"'\"'UNAVAILABLE: systemd is not running'\"'\"' >&2; exit 69; fi\nif [ -x /usr/bin/systemctl ]; then exec /usr/bin/systemctl --no-pager --plain --no-legend list-units --all --type=service; fi\nif [ -x /bin/systemctl ]; then exec /bin/systemctl --no-pager --plain --no-legend list-units --all --type=service; fi\necho '\"'\"'UNAVAILABLE: systemctl is not installed in a supported system path'\"'\"' >&2\nexit 69'",
		"containers": "/usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C /bin/sh -c 'set -eu\nif [ -x /usr/bin/docker ]; then docker=/usr/bin/docker\nelif [ -x /usr/local/bin/docker ]; then docker=/usr/local/bin/docker\nelse echo '\"'\"'UNAVAILABLE: Docker client is not installed in a supported system path'\"'\"' >&2; exit 69; fi\nif [ ! -S /var/run/docker.sock ]; then echo '\"'\"'UNAVAILABLE: local Docker socket is absent'\"'\"' >&2; exit 69; fi\n\"$docker\" --config /nonexistent/openxdr-inspection --host unix:///var/run/docker.sock ps -a --no-trunc --format '\"'\"'id={{.ID}} name={{.Names}} image={{.Image}} status={{.Status}} ports={{.Ports}}'\"'\"'\nids=$(\"$docker\" --config /nonexistent/openxdr-inspection --host unix:///var/run/docker.sock ps -aq --no-trunc)\ncount=0\nfor id in $ids; do\n case \"$id\" in *[!a-f0-9]*|'\"'\"''\"'\"') echo '\"'\"'INVALID_CONTAINER_ID'\"'\"' >&2; exit 65;; esac\n count=$((count + 1))\n if [ \"$count\" -gt 100 ]; then echo '\"'\"'TRUNCATED: state details limited to 100 containers'\"'\"'; break; fi\n \"$docker\" --config /nonexistent/openxdr-inspection --host unix:///var/run/docker.sock inspect --type container --format '\"'\"'{{.Id}} name={{.Name}} status={{.State.Status}} restart={{.RestartCount}} oom={{.State.OOMKilled}} exit={{.State.ExitCode}} started={{.State.StartedAt}} finished={{.State.FinishedAt}}'\"'\"' \"$id\"\ndone'",
		"disk":       "/usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C /usr/bin/df -P -l",
		"memory":     "/usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C /usr/bin/cat /proc/meminfo",
		"uptime":     "/usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C /usr/bin/cat /proc/uptime",
		"processes":  "/usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C /usr/bin/ps -eo pid,ppid,comm,pcpu,pmem --sort=-pcpu",
	}
	windows := map[string]string{
		"host":       "$ErrorActionPreference='Stop'; $os=CimCmdlets\\Get-CimInstance -ClassName Win32_OperatingSystem; [pscustomobject]@{Hostname=[System.Net.Dns]::GetHostName();OS=$os.Caption;Version=$os.Version;Architecture=$os.OSArchitecture;BootTime=$os.LastBootUpTime;UTC=[DateTime]::UtcNow} | Microsoft.PowerShell.Utility\\ConvertTo-Json -Compress",
		"accounts":   "$ErrorActionPreference='Stop'; $u=@(CimCmdlets\\Get-CimInstance -ClassName Win32_UserAccount -Filter 'LocalAccount=True' | Microsoft.PowerShell.Utility\\Select-Object Name,SID,Disabled,Lockout,PasswordRequired,PasswordExpires); $g=CimCmdlets\\Get-CimInstance -ClassName Win32_Group -Filter \"LocalAccount=True AND SID='S-1-5-32-544'\"; $m=@($g | CimCmdlets\\Get-CimAssociatedInstance -Association Win32_GroupUser | Microsoft.PowerShell.Utility\\Select-Object Name,Domain,SID); [pscustomobject]@{LocalAccounts=$u;Administrators=$m} | Microsoft.PowerShell.Utility\\ConvertTo-Json -Depth 4 -Compress",
		"ports":      "$ErrorActionPreference='Stop'; $tcp=@(NetTCPIP\\Get-NetTCPConnection -State Listen | Microsoft.PowerShell.Utility\\Select-Object LocalAddress,LocalPort,OwningProcess); $udp=@(NetTCPIP\\Get-NetUDPEndpoint | Microsoft.PowerShell.Utility\\Select-Object LocalAddress,LocalPort,OwningProcess); [pscustomobject]@{TCP=$tcp;UDP=$udp} | Microsoft.PowerShell.Utility\\ConvertTo-Json -Depth 4 -Compress",
		"services":   "$ErrorActionPreference='Stop'; Microsoft.PowerShell.Management\\Get-Service | Microsoft.PowerShell.Utility\\Select-Object Name,Status,StartType | Microsoft.PowerShell.Utility\\ConvertTo-Json -Compress",
		"containers": "$ErrorActionPreference='Stop'; $docker=$null; foreach($p in @('C:\\Program Files\\Docker\\Docker\\resources\\bin\\docker.exe','C:\\Program Files\\Docker\\docker.exe')) { if([System.IO.File]::Exists($p)) {$docker=$p; break} }; if(!$docker){throw 'UNAVAILABLE: Docker client is not installed in a supported system path'}; & $docker --config 'C:\\ProgramData\\OpenXDR\\inspection-no-config' --host 'npipe:////./pipe/docker_engine' ps -a --no-trunc --format 'id={{.ID}} name={{.Names}} image={{.Image}} status={{.Status}} ports={{.Ports}}'; if($LASTEXITCODE -ne 0){exit $LASTEXITCODE}; $ids=@(& $docker --config 'C:\\ProgramData\\OpenXDR\\inspection-no-config' --host 'npipe:////./pipe/docker_engine' ps -aq --no-trunc); if($LASTEXITCODE -ne 0){exit $LASTEXITCODE}; if($ids.Count -gt 100){'TRUNCATED: state details limited to 100 containers'}; foreach($id in ($ids | Microsoft.PowerShell.Utility\\Select-Object -First 100)){if($id -notmatch '^[a-f0-9]{12,64}$'){throw 'INVALID_CONTAINER_ID'}; & $docker --config 'C:\\ProgramData\\OpenXDR\\inspection-no-config' --host 'npipe:////./pipe/docker_engine' inspect --type container --format '{{.Id}} name={{.Name}} status={{.State.Status}} restart={{.RestartCount}} oom={{.State.OOMKilled}} exit={{.State.ExitCode}} started={{.State.StartedAt}} finished={{.State.FinishedAt}}' $id; if($LASTEXITCODE -ne 0){exit $LASTEXITCODE}}",
		"disk":       `CimCmdlets\Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType=3' | Microsoft.PowerShell.Utility\Select-Object DeviceID,Size,FreeSpace | Microsoft.PowerShell.Utility\ConvertTo-Json -Compress`,
		"memory":     `CimCmdlets\Get-CimInstance -ClassName Win32_OperatingSystem | Microsoft.PowerShell.Utility\Select-Object TotalVisibleMemorySize,FreePhysicalMemory | Microsoft.PowerShell.Utility\ConvertTo-Json -Compress`,
		"uptime":     `CimCmdlets\Get-CimInstance -ClassName Win32_OperatingSystem | Microsoft.PowerShell.Utility\Select-Object LastBootUpTime,LocalDateTime | Microsoft.PowerShell.Utility\ConvertTo-Json -Compress`,
		"processes":  `Microsoft.PowerShell.Management\Get-Process | Microsoft.PowerShell.Utility\Select-Object -First 200 -Property Id,ProcessName,CPU,WorkingSet64 | Microsoft.PowerShell.Utility\ConvertTo-Json -Compress`,
	}
	var cmd string
	switch os {
	case "linux":
		cmd = linux[operation]
	case "windows":
		cmd = windows[operation]
	}
	if cmd == "" {
		return "", errors.New("未知只读操作或操作系统；不执行，也不自动安装工具或改写命令")
	}
	return cmd, nil
}

// IssueInspection 不提供 safe 标志；先校验资产和会话，再从固定目录生成命令。
// 开关关闭或命中高风险名单时仍进入普通审批链路，审计和响应总开关始终生效。
func (g *Gate) IssueInspection(ctx context.Context, req Request, operation string) (*ent.Command, error) {
	if req.SessionID == nil || req.Origin != "ai" {
		return nil, errors.New("只读查询必须绑定 AI 会话")
	}
	if _, err := g.authorize(ctx, req); err != nil {
		return nil, err
	}
	a, err := g.DB.Asset.Get(ctx, req.Command.AssetID)
	if err != nil {
		return nil, err
	}
	if a.Os == nil {
		return nil, errors.New("资产操作系统未知")
	}
	cmd, err := inspectionCommand(*a.Os, operation)
	if err != nil {
		return nil, err
	}
	req.Command = response.Request{Kind: "exec", AssetID: a.ID, IncidentID: req.Command.IncidentID, Cmd: &cmd, TimeoutMS: 15000}
	req.fixedInspection, err = g.InspectionEnabled(ctx, req.GroupID)
	if err != nil {
		return nil, err
	}
	return g.Issue(ctx, req)
}
