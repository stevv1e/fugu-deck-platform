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
	raw, _ := json.Marshal(webhookSecret{URL: url, Token: token})
	return webhookPrefix + base64.RawURLEncoding.EncodeToString(raw)
}

func TestWebhookSecret(t *testing.T) {
	got, ok := parseWebhookSecret(webhookSecretForTest("https://bot.example.com/messages?key=secret", "bearer-token"))
	if !ok || got.URL != "https://bot.example.com/messages?key=secret" || got.Token != "bearer-token" {
		t.Fatal("корректное подключение отклонено")
	}
	for _, target := range []string{"http://bot.example.com/messages", "https://127.0.0.1/messages", "https://localhost/messages", "https://bot.example.com:8443/messages"} {
		if _, ok := parseWebhookSecret(webhookSecretForTest(target, "")); ok {
			t.Fatalf("опасный адрес принят: %s", target)
		}
	}
}

func TestWebhookSend(t *testing.T) {
	var gotBody map[string]string
	var gotAuth string
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			t.Error(err)
		}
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
	r := httptest.NewRequest("POST", "/webhook/send", strings.NewReader(`{"text":"Готово"}`))
	r.Header.Set("Authorization", "Bearer tok")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"status":202`) {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	if gotBody["text"] != "Готово" || len(gotBody) != 1 || gotAuth != "Bearer bearer-secret" {
		t.Fatalf("неверный запрос webhook: %#v auth=%q", gotBody, gotAuth)
	}

	for _, body := range []string{`{"text":""}`, `{"text":"x","url":"https://evil.example"}`, `{"text":"` + strings.Repeat("я", 20001) + `"}`} {
		r = httptest.NewRequest("POST", "/webhook/send", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer tok")
		w = httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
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
