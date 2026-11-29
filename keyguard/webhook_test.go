package keyguard

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func webhookSecretForTest(url, token string) string {
	return webhookSecretModeForTest(url, token, "")
}

func webhookSecretModeForTest(url, token, mode string) string {
	raw, _ := json.Marshal(webhookSecret{URL: url, Token: token, Mode: mode})
	return webhookPrefix + base64.RawURLEncoding.EncodeToString(raw)
}

func TestWebhookSecret(t *testing.T) {
	got, ok := parseWebhookSecret(webhookSecretForTest("https://bot.example.com/messages?key=secret", "bearer-token"))
	if !ok || got.URL != "https://bot.example.com/messages?key=secret" || got.Token != "bearer-token" || webhookBodyFormat(got.Mode) != "json" {
		t.Fatal("корректное подключение отклонено")
	}
	raw, ok := parseWebhookSecret(webhookSecretModeForTest("https://bot.example.com/messages", "", "raw"))
	if !ok || webhookBodyFormat(raw.Mode) != "raw" {
		t.Fatal("raw-режим отклонён")
	}
	if _, ok := parseWebhookSecret(webhookSecretModeForTest("https://bot.example.com/messages", "", "xml")); ok {
		t.Fatal("неизвестный формат принят")
	}
	for _, target := range []string{"http://bot.example.com/messages", "https://127.0.0.1/messages", "https://localhost/messages", "https://bot.example.com:8443/messages"} {
		if _, ok := parseWebhookSecret(webhookSecretForTest(target, "")); ok {
			t.Fatalf("опасный адрес принят: %s", target)
		}
	}
}

func TestWebhookSendJSONAndRaw(t *testing.T) {
	var gotRaw []byte
	var gotAuth, gotContentType string
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotContentType = r.Header.Get("Content-Type")
		gotRaw, _ = io.ReadAll(r.Body)
		w.WriteHeader(202)
	}))
	defer up.Close()
	store := NewMemStore()
	if err := store.Put(nil, "anna", "webhook", webhookSecretForTest("https://bot.example.com/messages", "bearer-secret")); err != nil {
		t.Fatal(err)
	}
	transport := up.Client().Transport.(*http.Transport).Clone()
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, up.Listener.Addr().String())
	}
	s := &Server{Providers: map[string]*Provider{"webhook": WebhookProvider()}, Store: store,
		Auth: StaticAuth{"tok": {Namespace: "deck-u-anna"}}, Upstream: up.Client(), MCPAllowIP: func(net.IP) bool { return true },
		MCPTransport: transport, Log: log.New(io.Discard, "", 0), Now: time.Now, MaxBody: 1 << 20}
	send := func(body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/webhook/send", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer tok")
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}
	w := send(`{"text":"Готово"}`)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"status":202`) {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	var gotBody map[string]string
	if json.Unmarshal(gotRaw, &gotBody) != nil || gotBody["text"] != "Готово" || len(gotBody) != 1 || gotAuth != "Bearer bearer-secret" {
		t.Fatalf("неверный JSON webhook: %#v auth=%q", gotBody, gotAuth)
	}

	if err := store.Put(nil, "anna", "webhook", webhookSecretModeForTest("https://bot.example.com/messages", "bearer-secret", "raw")); err != nil {
		t.Fatal(err)
	}
	w = send(`{"text":"Только текст"}`)
	if w.Code != 200 || string(gotRaw) != `"Только текст"` || gotContentType != "application/json" {
		t.Fatalf("raw webhook повреждён: code=%d body=%q content-type=%q", w.Code, gotRaw, gotContentType)
	}

	for _, body := range []string{`{"text":""}`, `{"text":"x","url":"https://evil.example"}`, `{"text":"` + strings.Repeat("я", 20001) + `"}`} {
		w = send(body)
		if w.Code != 400 {
			t.Fatalf("неверное сообщение принято: %d %s", w.Code, w.Body.String())
		}
	}
}

func TestWebhookProbeValidatesWithoutSending(t *testing.T) {
	s := &Server{}
	if !s.probe(t.Context(), WebhookProvider(), webhookSecretForTest("https://bot.example.com/messages", "")) {
		t.Fatal("корректный адрес отклонён")
	}
	if s.probe(t.Context(), WebhookProvider(), webhookSecretForTest("https://127.0.0.1/messages", "")) {
		t.Fatal("локальный адрес принят")
	}
}

func TestWebhookRejectsPrivateIP(t *testing.T) {
	if publicIP(net.ParseIP("127.0.0.1")) || publicIP(net.ParseIP("10.0.0.1")) || !publicIP(net.ParseIP("8.8.8.8")) {
		t.Fatal("фильтр публичных адресов неверен")
	}
}
