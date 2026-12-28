package main

import (
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
)

func main() {
	http.HandleFunc("POST /config", func(w http.ResponseWriter, r *http.Request) {
		var d struct {
			Header  map[string]any `json:"header"`
			Payload map[string]any `json:"payload"`
		}
		if json.NewDecoder(r.Body).Decode(&d) != nil {
			http.Error(w, "bad", 400)
			return
		}
		h := d.Header
		id, ok := h["messageId"].(string)
		ts, tok := h["timestamp"].(float64)
		if !ok || !tok || h["method"] != "GET" || h["namespace"] != "Appliance.Control.Electricity" || h["uuid"] != "1909032918797890800248e1e951406a" || d.Payload["channel"] != float64(0) {
			http.Error(w, "bad", 400)
			return
		}
		sum := md5.Sum([]byte(id + "fixture-key-not-for-production" + strconv.FormatInt(int64(ts), 10)))
		if h["sign"] != hex.EncodeToString(sum[:]) {
			http.Error(w, "bad", 400)
			return
		}
		h["method"] = "GETACK"
		h["from"] = "/appliance/1909032918797890800248e1e951406a/publish"
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"header": h, "payload": map[string]any{"electricity": map[string]any{"channel": 0, "current": 315, "voltage": 2304, "power": 65321}}})
	})
	fmt.Println("synthetic only")
	log.Fatal(http.ListenAndServe(":80", nil))
}
