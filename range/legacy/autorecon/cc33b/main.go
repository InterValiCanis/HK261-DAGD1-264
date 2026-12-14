// Kiểm thành phần 33b (iii-a), sửa đổi 14/12 21:05: gọi ĐÚNG mã của Auto-Recon (không sửa công cụ) cho 2 bước thụ động:
// domain.DomainOSINTSubfinder (subfinder v2.6.6: crtsh SQL -> HTTP https://crt.sh/?q=...) và link.GetURL
// (waybackurls: http://web.archive.org/cdx/search/cdx?...). In JSON: tên miền con + URL thu được.
// Dựng: range/legacy/autorecon/Dockerfile.cc33b (ngữ cảnh = clone ngoài repo đã áp bản vá; tệp này chép vào cmd/cc33b).
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"recon/pkg/collector/domain"
	"recon/pkg/collector/link"
)

func main() {
	d := os.Args[1]
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := make(chan string, 1000)
	t0 := time.Now()
	go domain.DomainOSINTSubfinder(ctx, cancel, d, "/app", ch)
	subs := []string{}
	for s := range ch {
		if s != "" {
			subs = append(subs, s)
		}
	}
	t1 := time.Now()
	targets := append([]string{d}, subs...)
	urls := map[string][]string{}
	for _, s := range targets {
		urls[s] = link.GetURL(ctx, s, 1)
	}
	out, _ := json.Marshal(map[string]interface{}{"domain": d, "subfinder": subs, "subfinder_s": t1.Sub(t0).Seconds(),
		"wayback_urls": urls, "total_s": time.Since(t0).Seconds()})
	fmt.Println(string(out))
}
