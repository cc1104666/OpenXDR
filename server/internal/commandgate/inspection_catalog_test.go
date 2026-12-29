package commandgate

import (
	"strings"
	"testing"
)

func TestInspectionCatalogAndDefaultPolicies(t *testing.T) {
	for _, osName := range []string{"linux", "windows"} {
		for _, operation := range InspectionOperations() {
			cmd, err := inspectionCommand(osName, operation)
			if err != nil || len(cmd) == 0 || len(cmd) > 32768 {
				t.Fatalf("%s/%s: %v", osName, operation, err)
			}
			for _, pattern := range DefaultAIDeny {
				match, err := Search(pattern, cmd)
				if err != nil || match {
					t.Fatalf("%s/%s 意外命中默认高风险名单 %s", osName, operation, pattern)
				}
			}
			if operation == "accounts" && strings.Contains(cmd, "/etc/shadow") {
				t.Fatal("不应访问密码散列文件")
			}
			if operation == "containers" && (strings.Contains(cmd, ".Config.Env") || strings.Contains(cmd, "json .")) {
				t.Fatal("不得输出完整容器配置")
			}
		}
	}
	for _, operation := range []string{"host; reboot", "accounts --all", "HOST", "unknown", "disk\nid"} {
		if _, err := inspectionCommand("linux", operation); err == nil {
			t.Fatal("接受了未知或带参数模板")
		}
	}
	a := InspectionOperations()
	a[0] = "reboot"
	if InspectionOperations()[0] != "disk" {
		t.Fatal("操作目录被调用方改写")
	}
}
