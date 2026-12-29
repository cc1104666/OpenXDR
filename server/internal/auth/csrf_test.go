package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestBrowserOriginBoundary(t *testing.T) {
	t.Setenv("ENROLL_PUBLIC_URL", "https://localhost:9443")
	t.Setenv("TRUSTED_ORIGINS", "https://192.0.2.26, https://admin.internal.example")
	cases := []struct {
		name, origin, fetch string
		want                int
	}{
		{"同源", "https://localhost:9443", "same-origin", 204},
		{"配置的内网入口", "https://192.0.2.26", "same-site", 204},
		{"配置的内网域名", "https://admin.internal.example", "same-site", 204},
		{"未配置的内网入口", "https://192.0.2.27", "same-site", 403},
		{"内网入口不允许降级 HTTP", "http://192.0.2.26", "same-site", 403},
		{"同站不同端口", "https://localhost:19443", "same-site", 403},
		{"跨站", "https://evil.example", "cross-site", 403},
		{"协议降级", "http://localhost:9443", "same-site", 403},
		{"不透明来源", "null", "cross-site", 403},
		{"伪装路径", "https://localhost:9443/path", "same-origin", 403},
		{"浏览器缺失来源", "", "same-origin", 403},
		{"非浏览器 API 客户端", "", "", 204},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := protectOrigin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
			for _, path := range []string{"/api/login", "/api/logout", "/api/users"} {
				r := httptest.NewRequest("POST", "http://server:8080"+path, nil)
				if c.origin != "" {
					r.Header.Set("Origin", c.origin)
				}
				if c.fetch != "" {
					r.Header.Set("Sec-Fetch-Site", c.fetch)
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code != c.want {
					t.Errorf("%s: got %d want %d", path, w.Code, c.want)
				}
			}
		})
	}
	// 保护层必须位于登录处理之前，否则 nil DB 会暴露漏拦截。
	r := httptest.NewRequest("POST", "http://server/api/login", nil)
	r.Header.Set("Origin", "https://evil.example")
	w := httptest.NewRecorder()
	Middleware(nil, http.NotFoundHandler()).ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal(w.Code)
	}
}
