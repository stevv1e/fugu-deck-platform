package keyguard

// Произвольный HTTPS webhook владельца. Адрес, формат тела и необязательный Bearer-токен хранятся HPKE-секретом;
// пространство передаёт только text. JSON-режим отправляет {"text":"…"}, raw — текст как JSON-строку без объекта.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"
)

const webhookPrefix = "v1."

type webhookSecret struct {
	URL   string `json:"url"`
	Token string `json:"token,omitempty"`
	Mode  string `json:"mode,omitempty"`
}

func WebhookProvider() *Provider {
	return &Provider{Name: "webhook", Kind: "webhook"}
}

func webhookBodyFormat(mode string) string {
	if mode == "" {
		return "json"
	}
	return mode
}

func parseWebhookSecret(encoded string) (webhookSecret, bool) {
	var out webhookSecret
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(encoded, webhookPrefix))
	if !strings.HasPrefix(encoded, webhookPrefix) || err != nil || json.Unmarshal(raw, &out) != nil || len(out.URL) > 240 || len(out.Token) > 128 {
		return out, false
	}
	u, err := mcpURL(out.URL)
	if err != nil || (out.Token != "" && !validKey(out.Token)) || (out.Mode != "" && out.Mode != "json" && out.Mode != "raw") {
		return out, false
	}
	out.URL = u.String()
	return out, true
}

type webhookSendIn struct {
	Text string `json:"text"`
}

func (s *Server) handleWebhookSend(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		fail(w, 405, "POST")
		return
	}
	c, err := s.caller(r)
	if err != nil || !strings.HasPrefix(c.Namespace, "deck-u-") {
		fail(w, 403, "Webhook доступен из личного пространства")
		return
	}
	if s.Providers["webhook"] == nil {
		fail(w, 404, "Webhook не настроен")
		return
	}
	body, ok := s.readBody(w, r)
	if !ok {
		return
	}
	var in webhookSendIn
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if dec.Decode(&in) != nil || dec.Decode(&struct{}{}) != io.EOF || strings.TrimSpace(in.Text) == "" || utf8.RuneCountInString(in.Text) > 20000 {
		fail(w, 400, "Нужен только text (1..20000 символов)")
		return
	}
	user := strings.TrimPrefix(c.Namespace, "deck-u-")
	encoded, err := s.Store.Get(r.Context(), user, "webhook")
	if err != nil {
		fail(w, 409, "Webhook не подключён")
		return
	}
	target, valid := parseWebhookSecret(encoded)
	if !valid {
		fail(w, 409, "Подключение webhook повреждено — сохраните его заново")
		return
	}
	var payload []byte
	if target.Mode == "raw" {
		payload, _ = json.Marshal(in.Text)
	} else {
		payload, _ = json.Marshal(map[string]string{"text": in.Text})
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	up, _ := http.NewRequestWithContext(ctx, http.MethodPost, target.URL, bytes.NewReader(payload))
	up.Header.Set("Content-Type", "application/json")
	up.Header.Set("User-Agent", "FuguDeck-webhook/1")
	if target.Token != "" {
		up.Header.Set("Authorization", "Bearer "+target.Token)
	}
	resp, err := s.mcpHTTP().Do(up)
	if err != nil {
		fail(w, 502, "Webhook недоступен или адрес не находится в открытом интернете")
		return
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	u, _ := mcpURL(target.URL)
	s.Log.Printf("event=webhook.send ns=%s user=%s host=%s status=%d", logNS(c.Namespace), uid(user), u.Hostname(), resp.StatusCode)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		fail(w, 502, "Webhook отклонил сообщение")
		return
	}
	json.NewEncoder(w).Encode(map[string]any{"ok": true, "status": resp.StatusCode})
}
