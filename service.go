package main

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	mqtt "github.com/eclipse/paho.mqtt.golang"
	sdk "github.com/thingspanel/device-connector-sdk-go"
)

type remoteDevice struct {
	ID        string
	Name      string
	Type      string
	Value     map[string]any
	Unit      string
	UpdatedAt time.Time
}
type serviceClient struct {
	baseURL, station, key string
	http                  *http.Client
}

func newServiceClient(cfg map[string]any) (*serviceClient, error) {
	base := strings.TrimRight(value(cfg, "base_url"), "/")
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "http" || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("base_url: approved local HTTP origin required")
	}
	ip, err := netip.ParseAddr(u.Hostname())
	if err != nil || ip.Zone() != "" || ip.IsMulticast() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || (!ip.IsPrivate() && !ip.IsLoopback()) {
		return nil, fmt.Errorf("private numeric IP required")
	}
	allowed := false
	for _, a := range strings.Split(getenv("MEROSS_ALLOWED_IPS"), ",") {
		x, e := netip.ParseAddr(strings.TrimSpace(a))
		if e == nil && x == ip {
			allowed = true
		}
	}
	if !ip.IsLoopback() && u.Port() != "" && u.Port() != "80" {
		return nil, fmt.Errorf("only device HTTP port 80 is allowed")
	}
	if !allowed {
		return nil, fmt.Errorf("device IP not approved")
	}
	station := value(cfg, "device_uuid")
	if len(station) != 32 {
		return nil, fmt.Errorf("device_uuid must be 32 lowercase hex characters")
	}
	if _, e := hex.DecodeString(station); e != nil || station != strings.ToLower(station) {
		return nil, fmt.Errorf("invalid device_uuid")
	}
	key := value(cfg, "device_key")
	if key == "" || len(key) > 256 {
		return nil, fmt.Errorf("nonempty device_key required; no unsigned fallback")
	}
	d := net.Dialer{Timeout: 3 * time.Second}
	t := &http.Transport{Proxy: nil, DialContext: d.DialContext, DisableKeepAlives: true}
	return &serviceClient{base, station, key, &http.Client{Transport: t, Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

const namespace = "Appliance.Control.Electricity"

type rpcHeader struct {
	MessageID      string `json:"messageId"`
	Method         string `json:"method"`
	Namespace      string `json:"namespace"`
	From           string `json:"from"`
	Sign           string `json:"sign"`
	Timestamp      int64  `json:"timestamp"`
	PayloadVersion int    `json:"payloadVersion"`
	UUID           string `json:"uuid,omitempty"`
	TriggerSrc     string `json:"triggerSrc,omitempty"`
	TimestampMS    int    `json:"timestampMs"`
}
type rpcMessage struct {
	Header  rpcHeader       `json:"header"`
	Payload json.RawMessage `json:"payload"`
}

func sign(id, key string, ts int64) string {
	sum := md5.Sum([]byte(id + key + strconv.FormatInt(ts, 10)))
	return hex.EncodeToString(sum[:])
}
func (c *serviceClient) devices(ctx context.Context) ([]remoteDevice, error) {
	var nonce [16]byte
	if _, e := rand.Read(nonce[:]); e != nil {
		return nil, e
	}
	id := hex.EncodeToString(nonce[:])
	ts := time.Now().Unix()
	packet := rpcMessage{rpcHeader{MessageID: id, Method: "GET", Namespace: namespace, From: "MerossClient", TriggerSrc: "MerossClient", Sign: sign(id, c.key, ts), Timestamp: ts, PayloadVersion: 1, UUID: c.station}, json.RawMessage(`{"channel":0}`)}
	raw, e := json.Marshal(packet)
	if e != nil {
		return nil, e
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/config", bytes.NewReader(raw))
	if e != nil {
		return nil, e
	}
	req.Header.Set("Content-Type", "application/json")
	resp, e := c.http.Do(req)
	if e != nil {
		return nil, fmt.Errorf("Meross unavailable")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("device HTTP %d", resp.StatusCode)
	}
	body, e := io.ReadAll(io.LimitReader(resp.Body, 32769))
	if e != nil || len(body) > 32768 {
		return nil, fmt.Errorf("invalid response size")
	}
	var ack rpcMessage
	if json.Unmarshal(body, &ack) != nil {
		return nil, fmt.Errorf("invalid response")
	}
	h := ack.Header
	if h.MessageID != id || h.Namespace != namespace || h.Method != "GETACK" || h.PayloadVersion != 1 || h.Timestamp <= 0 || subtle.ConstantTimeCompare([]byte(h.Sign), []byte(sign(id, c.key, h.Timestamp))) != 1 {
		return nil, fmt.Errorf("invalid authenticated response")
	}
	if h.From != "/appliance/"+c.station+"/publish" || (h.UUID != "" && h.UUID != c.station) {
		return nil, fmt.Errorf("unexpected device identity")
	}
	var p struct {
		Electricity struct {
			Channel *int     `json:"channel"`
			Current *float64 `json:"current"`
			Voltage *float64 `json:"voltage"`
			Power   *float64 `json:"power"`
		} `json:"electricity"`
	}
	if json.Unmarshal(ack.Payload, &p) != nil {
		return nil, fmt.Errorf("invalid measurement")
	}
	v := p.Electricity
	if v.Channel != nil && *v.Channel != 0 {
		return nil, fmt.Errorf("unexpected channel")
	}
	if v.Current == nil || v.Voltage == nil || v.Power == nil {
		return nil, fmt.Errorf("missing measurement")
	}
	for _, f := range []float64{*v.Current, *v.Voltage, *v.Power} {
		if math.IsNaN(f) || math.IsInf(f, 0) || f < 0 {
			return nil, fmt.Errorf("invalid measurement")
		}
	}
	m := map[string]any{"current_a": *v.Current / 1000, "voltage_v": *v.Voltage / 10, "power_w": *v.Power / 1000}
	return []remoteDevice{{c.station, "Meross electricity channel 0", "electricity", m, "", time.Now().UTC()}}, nil
}

type handler struct {
	info      sdk.ConnectorInfo
	mu        sync.RWMutex
	bound     map[string]map[string]any // platform device ID -> merged service and device config
	tokens    map[string]string
	clients   map[string]mqtt.Client
	reconcile chan struct{}
}

func newHandler(info sdk.ConnectorInfo) *handler {
	return &handler{info: info, bound: map[string]map[string]any{}, tokens: map[string]string{}, clients: map[string]mqtt.Client{}, reconcile: make(chan struct{}, 1)}
}

func (h *handler) FormConfig(context.Context) (sdk.FormConfig, error) {
	return sdk.FormConfig{Schema: map[string]any{"type": "object", "title": "Meross 局域网只读电量采集", "properties": map[string]any{
		"base_url":    map[string]any{"type": "string", "title": "服务地址", "description": "设备已授权的私有 IP，例如 http://192.168.1.10"},
		"device_uuid": map[string]any{"type": "string", "title": "已授权设备 UUID"},
		"device_key":  map[string]any{"type": "string", "title": "已授权设备密钥", "format": "password"},
	}, "required": []string{"base_url", "device_uuid", "device_key"}, "x-order": []string{"base_url", "device_uuid", "device_key"}}}, nil
}

func (h *handler) FormConfigFor(ctx context.Context, req sdk.FormConfigRequest) (sdk.FormConfig, error) {
	if req.FormType == "CFG" {
		return sdk.FormConfig{Schema: map[string]any{
			"type": "object", "title": "模拟云服务设备配置", "properties": map[string]any{},
		}}, nil
	}
	return h.FormConfig(ctx)
}

func (h *handler) RawFormDataFor(_ context.Context, req sdk.FormConfigRequest) (any, bool, error) {
	if req.FormType == "VCRT" {
		return map[string]any{}, true, nil
	}
	return nil, false, nil
}

func (h *handler) ListDevices(ctx context.Context, req sdk.DeviceListRequest) (sdk.DeviceListResponse, error) {
	var cfg map[string]any
	if err := json.Unmarshal([]byte(req.Voucher), &cfg); err != nil {
		return sdk.DeviceListResponse{}, fmt.Errorf("invalid access-point voucher: %w", err)
	}
	c, err := newServiceClient(cfg)
	if err != nil {
		return sdk.DeviceListResponse{}, err
	}
	items, err := c.devices(ctx)
	if err != nil {
		return sdk.DeviceListResponse{}, err
	}
	list := make([]sdk.DiscoveredDevice, 0, len(items))
	for _, d := range items {
		if strings.TrimSpace(d.ID) == "" {
			continue
		}
		externalNumber := deviceNumber(d.ID)
		list = append(list, sdk.DiscoveredDevice{DeviceName: d.Name, DeviceNumber: externalNumber, Description: "Meross electricity (" + d.Type + ")", ProtocolConfig: marshal(map[string]any{"remote_id": d.ID, "metric": d.Type, "device_number": externalNumber}), AdditionalInfo: marshal(map[string]any{"unit": d.Unit, "value": d.Value})})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].DeviceNumber < list[j].DeviceNumber })
	page, size := req.Page, req.PageSize
	if page < 1 {
		page = 1
	}
	if size > 100 {
		size = 100
	}
	if page > 10000 {
		return sdk.DeviceListResponse{Total: len(list)}, nil
	}
	if size < 1 {
		size = 10
	}
	start := (page - 1) * size
	end := start + size
	if start > len(list) {
		start = len(list)
	}
	if end > len(list) {
		end = len(list)
	}
	return sdk.DeviceListResponse{Total: len(list), List: list[start:end]}, nil
}

func (h *handler) OnDeviceAdd(_ context.Context, req sdk.DeviceAddRequest) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.tokens[req.DeviceID] != req.AccessToken {
		if client := h.clients[req.DeviceID]; client != nil {
			client.Disconnect(250)
		}
		delete(h.clients, req.DeviceID)
	}
	h.bound[req.DeviceID] = clone(req.DeviceConfig)
	h.tokens[req.DeviceID] = req.AccessToken
	return nil
}
func (h *handler) OnConfigUpdate(_ context.Context, req sdk.ConfigUpdateRequest) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.bound[req.DeviceID] = clone(req.DeviceConfig)
	return nil
}
func (h *handler) OnDeviceDelete(_ context.Context, req sdk.DeviceDeleteRequest) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.bound, req.DeviceID)
	delete(h.tokens, req.DeviceID)
	if c := h.clients[req.DeviceID]; c != nil {
		c.Disconnect(250)
	}
	delete(h.clients, req.DeviceID)
	return nil
}
func (h *handler) OnEvent(context.Context, sdk.EventNotification) error {
	select {
	case h.reconcile <- struct{}{}:
	default:
	}
	return nil
}

func value(m map[string]any, k string) string {
	if m == nil {
		return ""
	}
	s, _ := m[k].(string)
	return strings.TrimSpace(s)
}
func marshal(v any) string { b, _ := json.Marshal(v); return string(b) }
func clone(m map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range m {
		out[k] = v
	}
	return out
}
func deviceNumber(id string) string {
	hash := sha256.Sum256([]byte(id))
	return fmt.Sprintf("meross-%x", hash[:12])
}
func (h *handler) snapshot() (map[string]map[string]any, map[string]string) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	cfg := map[string]map[string]any{}
	tok := map[string]string{}
	for id, c := range h.bound {
		cfg[id] = clone(c)
		tok[id] = h.tokens[id]
	}
	return cfg, tok
}

func (h *handler) runTelemetry(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			h.mu.Lock()
			for _, c := range h.clients {
				c.Disconnect(250)
			}
			h.mu.Unlock()
			return
		case <-ticker.C:
			h.publishTelemetry(ctx)
		}
	}
}

func (h *handler) offline(id string, cfg map[string]any, token string) {
	m := h.mqttClient(id, token)
	if m == nil {
		return
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	if reflect.DeepEqual(cfg, h.bound[id]) && h.tokens[id] == token {
		m.Publish("devices/status/"+id, 1, false, []byte("0")).WaitTimeout(5 * time.Second)
	}
}
func (h *handler) publishTelemetry(ctx context.Context) {
	if h.info.MQTTBroker == "" {
		return
	}
	configs, tokens := h.snapshot()
	for deviceID, cfg := range configs {
		client, err := newServiceClient(cfg)
		if err != nil {
			h.offline(deviceID, cfg, tokens[deviceID])
			continue
		}
		devices, err := client.devices(ctx)
		if err != nil {
			h.offline(deviceID, cfg, tokens[deviceID])
			continue
		}
		remoteID := value(cfg, "remote_id")
		var found *remoteDevice
		for i := range devices {
			if devices[i].ID == remoteID {
				found = &devices[i]
				break
			}
		}
		if found == nil {
			h.offline(deviceID, cfg, tokens[deviceID])
			continue
		}
		m := h.mqttClient(deviceID, tokens[deviceID])
		if m == nil {
			continue
		}
		h.mu.RLock()
		if !reflect.DeepEqual(cfg, h.bound[deviceID]) || tokens[deviceID] != h.tokens[deviceID] {
			h.mu.RUnlock()
			continue
		}
		payloadMap := clone(found.Value)
		payloadMap["observed_at"] = found.UpdatedAt.UTC().Format(time.RFC3339Nano)
		payload, err := json.Marshal(payloadMap)
		if err != nil {
			h.mu.RUnlock()
			continue
		}
		t := m.Publish("devices/telemetry", 1, false, payload)
		if !t.WaitTimeout(5*time.Second) || t.Error() != nil {
			h.mu.RUnlock()
			continue
		}
		st := m.Publish("devices/status/"+deviceID, 1, false, []byte("1"))
		st.WaitTimeout(5 * time.Second)
		h.mu.RUnlock()
	}
}

func (h *handler) mqttClient(deviceID, token string) mqtt.Client {
	h.mu.Lock()
	defer h.mu.Unlock()
	if token == "" || h.tokens[deviceID] != token {
		return nil
	}
	if client := h.clients[deviceID]; client != nil {
		if client.IsConnected() {
			return client
		}
		client.Disconnect(250)
		delete(h.clients, deviceID)
	}
	opts := mqtt.NewClientOptions().AddBroker(h.info.MQTTBroker).SetClientID("svc-" + deviceID).SetUsername(token).SetConnectTimeout(5 * time.Second).SetAutoReconnect(false)
	c := mqtt.NewClient(opts)
	t := c.Connect()
	if !t.WaitTimeout(6*time.Second) || t.Error() != nil {
		return nil
	}
	h.clients[deviceID] = c
	return c
}
