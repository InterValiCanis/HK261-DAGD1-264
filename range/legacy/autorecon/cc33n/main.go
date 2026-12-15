// Kiểm thành phần 33b-native (bước Nuclei): gọi ĐÚNG vuln.ScanVulnerability của Auto-Recon (bản vá allowlist) lên các đích
// cho sẵn, in JSON: template có kết quả, đích đã quét xong, thời gian. Chép vào cmd/cc33b khi dựng (Dockerfile.cc33b).
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"recon/pkg/collector/port"
	"recon/pkg/collector/vuln"
	data "recon/pkg/data/type"
)

func main() {
	// CC33N_PORTS=1: gọi thêm ĐÚNG port.ScanPortAndService (nmap -O -sV, đọc XML) cho từng đích
	ports := map[string]map[string]string{}
	if os.Getenv("CC33N_PORTS") == "1" {
		for i, d := range os.Args[1:] {
			var info data.InfoSubDomain
			port.ScanPortAndService(i, d, &info, "/app")
			ports[d] = info.PortAndService
		}
	}
	ch := make(chan string, 100)
	done := map[string]bool{}
	res := map[string][]data.InfoVulnerability{}
	for _, d := range os.Args[1:] {
		ch <- d
	}
	close(ch)
	t0 := time.Now()
	vuln.ScanVulnerability(done, context.Background(), ch, res, 1)
	ids := map[string]bool{}
	for _, rows := range res {
		for _, r := range rows {
			ids[r.TemplateID+"|"+r.Severity] = true
		}
	}
	out, _ := json.Marshal(map[string]interface{}{"done": done, "ids": ids, "ports": ports, "s": time.Since(t0).Seconds()})
	fmt.Println("CC33N " + string(out))
}
