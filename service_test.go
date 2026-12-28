package main

import (
	"context"
	"encoding/json"
	sdk "github.com/thingspanel/device-connector-sdk-go"
	"net/http"
	"net/http/httptest"
	"testing"
)

const uuid = "1909032918797890800248e1e951406a"
const key = "fixture-key-not-for-production"

func TestReadAndDiscovery(t *testing.T) {
	t.Setenv("MEROSS_ALLOWED_IPS", "127.0.0.1")
	bad := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/config" {
			t.Error("wrong HTTP endpoint")
			w.WriteHeader(400)
			return
		}
		var msg rpcMessage
		if json.NewDecoder(r.Body).Decode(&msg) != nil || msg.Header.Method != "GET" || msg.Header.Namespace != namespace || msg.Header.Sign != sign(msg.Header.MessageID, key, msg.Header.Timestamp) || msg.Header.UUID != uuid || string(msg.Payload) != `{"channel":0}` {
			t.Error("bad request")
			w.WriteHeader(400)
			return
		}
		msg.Header.Method = "GETACK"
		msg.Header.From = "/appliance/" + uuid + "/publish"
		msg.Payload = json.RawMessage(`{"electricity":{"channel":0,"current":315,"voltage":2304,"power":65321}}`)
		switch bad {
		case "sign":
			msg.Header.Sign = "wrong"
		case "identity":
			msg.Header.From = "/appliance/other/publish"
		case "error":
			msg.Header.Method = "ERROR"
		case "nonce":
			msg.Header.MessageID = "different"
		case "missing":
			msg.Payload = json.RawMessage(`{"electricity":{"current":3}}`)
		case "channel":
			msg.Payload = json.RawMessage(`{"electricity":{"channel":1,"current":315,"voltage":2304,"power":65321}}`)
		}
		json.NewEncoder(w).Encode(msg)
	}))
	defer srv.Close()
	cfg := map[string]any{"base_url": srv.URL, "device_uuid": uuid, "device_key": key}
	cli, e := newServiceClient(cfg)
	if e != nil {
		t.Fatal(e)
	}
	items, e := cli.devices(context.Background())
	if e != nil || len(items) != 1 {
		t.Fatal(items, e)
	}
	if m := items[0].Value; m["current_a"] != 0.315 || m["voltage_v"] != 230.4 || m["power_w"] != 65.321 {
		t.Fatal(m)
	}
	voucher, _ := json.Marshal(cfg)
	h := newHandler(sdk.ConnectorInfo{})
	d, e := h.ListDevices(context.Background(), sdk.DeviceListRequest{Voucher: string(voucher)})
	if e != nil || d.Total != 1 {
		t.Fatal(d, e)
	}
	for _, v := range []string{"sign", "identity", "error", "nonce", "missing", "channel"} {
		t.Run(v, func(t *testing.T) {
			bad = v
			if _, e := cli.devices(context.Background()); e == nil {
				t.Fatal("accepted malformed response")
			}
		})
	}
}
func TestAllowlist(t *testing.T) {
	t.Setenv("MEROSS_ALLOWED_IPS", "127.0.0.1")
	for _, cfg := range []map[string]any{
		{"base_url": "http://192.168.1.9", "device_uuid": uuid, "device_key": key}, {"base_url": "http://127.0.0.1", "device_uuid": uuid}, {"base_url": "http://127.0.0.1", "device_uuid": "wrong", "device_key": key},
	} {
		if _, e := newServiceClient(cfg); e == nil {
			t.Fatal("accepted unsafe config")
		}
	}
}
