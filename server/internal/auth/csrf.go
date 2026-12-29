package auth

import (
	"net/http"
	"net/url"
	"os"
	"strings"
)

// 同源校验必须覆盖登录和登出；SameSite 不能隔离同站点的其它端口。
// 无浏览器来源头的 API 客户端继续使用既有认证；浏览器的缺失/不透明来源失败关闭。
func protectOrigin(next http.Handler) http.Handler {
	publicURL := strings.TrimRight(os.Getenv("ENROLL_PUBLIC_URL"), "/")
	allowedOrigins := map[string]struct{}{}
	if key := originKey(publicURL); key != "" {
		allowedOrigins[key] = struct{}{}
	}
	for _, configured := range strings.Split(os.Getenv("TRUSTED_ORIGINS"), ",") {
		if key := originKey(strings.TrimSpace(configured)); key != "" {
			allowedOrigins[key] = struct{}{}
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next.ServeHTTP(w, r)
			return
		}
		reject := func() { http.Error(w, "请求来源不受信任", http.StatusForbidden) }
		origins := r.Header.Values("Origin")
		if len(origins) == 0 {
			if r.Header.Get("Sec-Fetch-Site") != "" || r.Header.Get("Referer") != "" {
				reject()
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		if len(origins) != 1 {
			reject()
			return
		}
		origin := originKey(origins[0])
		if origin == "" {
			reject()
			return
		}
		_, allowed := allowedOrigins[origin]
		if !allowed && publicURL == "" {
			scheme := "http"
			if r.TLS != nil {
				scheme = "https"
			}
			// 没有配置公网地址时仅允许直连同源；不信任客户端可伪造的代理头。
			allowed = strings.EqualFold(origin, scheme+"://"+r.Host)
		}
		if !allowed {
			reject()
			return
		}
		next.ServeHTTP(w, r)
	})
}

func originKey(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	return strings.ToLower(u.Scheme + "://" + u.Host)
}
