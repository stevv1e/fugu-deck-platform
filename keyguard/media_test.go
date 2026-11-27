package keyguard

import (
	"bytes"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func mediaTestServer(t *testing.T, provider string) (*Server, *httptest.Server) {
	t.Helper()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if provider == "openai" && (r.URL.Path != "/v1/audio/transcriptions" || !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ")) {
			t.Error("неверный путь или авторизация OpenAI")
		}
		if provider == "google" && (r.URL.Path != "/v1beta/models/gemini-3.8-flash:generateContent" || r.Header.Get("x-goog-api-key") == "") {
			t.Error("неверный путь или авторизация Google")
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"segments":[]}`)
	}))
	store := NewMemStore()
	if err := store.Put(nil, "anna", provider, "secret-key"); err != nil {
		t.Fatal(err)
	}
	s := &Server{Providers: map[string]*Provider{provider: {Name: provider, BaseURL: up.URL, AuthHeader: "authorization",
		MediaPerMinute: map[string]float64{"gpt-4o-transcribe-diarize": 0.01, "gemini-3.8-flash": 0.01}}},
		Store: store, Auth: StaticAuth{"tok": {Namespace: "deck-u-anna"}}, Ledger: NewLedger(), Upstream: up.Client(),
		Log: log.New(io.Discard, "", 0), Now: time.Now, MaxBody: maxMediaBody}
	t.Cleanup(up.Close)
	return s, up
}

func TestMediaTranscribeOpenAI(t *testing.T) {
	s, _ := mediaTestServer(t, "openai")
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	mw.WriteField("model", "gpt-4o-transcribe-diarize")
	mw.WriteField("response_format", "diarized_json")
	mw.WriteField("chunking_strategy", "auto")
	part, _ := mw.CreateFormFile("file", "voice.ogg")
	part.Write([]byte("audio"))
	mw.Close()
	r := httptest.NewRequest("POST", "/media/openai/audio/transcriptions", &body)
	r.Header.Set("Content-Type", mw.FormDataContentType())
	r.Header.Set("X-Deck-Media-Seconds", "60")
	r.Header.Set("Authorization", "Bearer tok")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}

func TestMediaTranscribeGoogleAndRejectUnknownModel(t *testing.T) {
	s, _ := mediaTestServer(t, "google")
	r := httptest.NewRequest("POST", "/media/google/transcribe", strings.NewReader(`{"contents":[{"parts":[]}],"generationConfig":{"responseMimeType":"application/json","maxOutputTokens":16384,"responseSchema":{"type":"ARRAY","items":{"type":"OBJECT","properties":{"start":{"type":"NUMBER"},"end":{"type":"NUMBER"},"text":{"type":"STRING"},"speaker":{"type":"STRING"}},"required":["start","end","text"]}}}}`))
	r.Header.Set("X-Deck-Model", "gemini-3.8-flash")
	r.Header.Set("X-Deck-Media-Seconds", "30")
	r.Header.Set("Authorization", "Bearer tok")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	r = httptest.NewRequest("POST", "/media/google/transcribe", strings.NewReader(`{"contents":[]}`))
	r.Header.Set("X-Deck-Model", "unknown")
	r.Header.Set("X-Deck-Media-Seconds", "30")
	r.Header.Set("Authorization", "Bearer tok")
	w = httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 400 {
		t.Fatalf("неизвестная модель принята: %d", w.Code)
	}
}

func TestMediaTranscribeGoogleRejectsUnsafeGenerationConfig(t *testing.T) {
	for _, body := range []string{
		`{"contents":[{"parts":[]}],"generationConfig":{"responseMimeType":"application/json","maxOutputTokens":16385}}`,
		`{"contents":[{"parts":[]}],"generationConfig":{"responseMimeType":"application/json","maxOutputTokens":1.5}}`,
		`{"contents":[{"parts":[]}],"generationConfig":{"responseMimeType":"application/json","responseSchema":{"type":"OBJECT"}}}`,
	} {
		if err := checkTranscribeJSON([]byte(body)); err == nil {
			t.Fatalf("небезопасный generationConfig принят: %s", body)
		}
	}
}

func TestMediaExtractStreamsThroughWorker(t *testing.T) {
	s, _ := mediaTestServer(t, "google")
	var got []byte
	worker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer worker-secret" || r.Header.Get("X-Deck-Media-Chunk-Seconds") != "600" {
			t.Error("неверная авторизация или длина фрагмента")
		}
		got, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/x-tar")
		w.Header().Set("X-Deck-Media-Duration", "120")
		io.WriteString(w, "audio-archive")
	}))
	defer worker.Close()
	s.MediaWorkerURL = worker.URL
	s.MediaWorkerToken = "worker-secret"
	s.MediaWorkerHTTP = worker.Client()
	r := httptest.NewRequest("POST", "/media/extract", strings.NewReader("video"))
	r.Header.Set("Authorization", "Bearer tok")
	r.Header.Set("X-Deck-Media-Chunk-Seconds", "600")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 200 || w.Body.String() != "audio-archive" || string(got) != "video" {
		t.Fatalf("%d %q, worker получил %q", w.Code, w.Body.String(), got)
	}
	if w.Header().Get("X-Deck-Media-Duration") != "120" {
		t.Fatal("потеряна длительность видео")
	}
}

func TestMediaExtractRejectsOversizeAndMissingWorker(t *testing.T) {
	s, _ := mediaTestServer(t, "google")
	r := httptest.NewRequest("POST", "/media/extract", strings.NewReader("video"))
	r.Header.Set("Authorization", "Bearer tok")
	r.Header.Set("X-Deck-Media-Chunk-Seconds", "600")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 503 {
		t.Fatalf("без worker получен %d", w.Code)
	}
	s.MediaWorkerURL = "https://worker.invalid"
	s.MediaWorkerToken = "worker-secret"
	r = httptest.NewRequest("POST", "/media/extract", strings.NewReader("video"))
	r.ContentLength = maxMediaSourceBody + 1
	r.Header.Set("Authorization", "Bearer tok")
	r.Header.Set("X-Deck-Media-Chunk-Seconds", "600")
	w = httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 400 {
		t.Fatalf("слишком большой файл получил %d", w.Code)
	}
}

func TestMediaPDFStreamsToDedicatedWorkerPath(t *testing.T) {
	s, _ := mediaTestServer(t, "google")
	var got []byte
	worker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/media-worker/pdf" || r.Header.Get("Authorization") != "Bearer worker-secret" {
			t.Errorf("неверный worker route или авторизация: %s", r.URL.Path)
		}
		if r.Header.Get("X-Deck-Job-Id") != "pdf-job-0001" || r.Header.Get("X-Deck-PDF-Start") != "2" ||
			r.Header.Get("X-Deck-PDF-End") != "8" || r.Header.Get("X-Deck-Namespace") != "deck-u-anna" {
			t.Errorf("потеряны ID, диапазон или namespace: %+v", r.Header)
		}
		got, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Deck-Job-Id", "pdf-job-0001")
		io.WriteString(w, `{"pages":[],"text":"ok"}`)
	}))
	defer worker.Close()
	s.MediaWorkerURL = worker.URL + "/media-worker/extract"
	s.MediaWorkerToken = "worker-secret"
	s.MediaWorkerHTTP = worker.Client()
	r := httptest.NewRequest("POST", "/media/pdf", strings.NewReader("pdf-content"))
	r.Header.Set("Authorization", "Bearer tok")
	r.Header.Set("X-Deck-Job-Id", "pdf-job-0001")
	r.Header.Set("X-Deck-PDF-Start", "2")
	r.Header.Set("X-Deck-PDF-End", "8")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 200 || string(got) != "pdf-content" || !strings.Contains(w.Body.String(), `"text":"ok"`) ||
		w.Header().Get("X-Deck-Job-Id") != "pdf-job-0001" {
		t.Fatalf("%d %q, worker получил %q", w.Code, w.Body.String(), got)
	}
}

func TestMediaPDFJobControlUsesFixedRoutesAndNamespace(t *testing.T) {
	s, _ := mediaTestServer(t, "google")
	var paths []string
	worker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.Method+" "+r.URL.Path)
		if r.Header.Get("X-Deck-Namespace") != "deck-u-anna" || r.Header.Get("Authorization") != "Bearer worker-secret" {
			t.Errorf("неверные границы пространства: %+v", r.Header)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Deck-Job-Id", "pdf-job-0001")
		io.WriteString(w, `{"job_id":"pdf-job-0001","status":"running"}`)
	}))
	defer worker.Close()
	s.MediaWorkerURL = worker.URL + "/media-worker/extract"
	s.MediaWorkerToken = "worker-secret"
	s.MediaWorkerHTTP = worker.Client()
	for _, item := range []struct{ method, path string }{
		{"GET", "/media/pdf/pdf-job-0001"},
		{"GET", "/media/pdf/pdf-job-0001/result"},
		{"POST", "/media/pdf/pdf-job-0001/cancel"},
	} {
		r := httptest.NewRequest(item.method, item.path, nil)
		r.Header.Set("Authorization", "Bearer tok")
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if w.Code != 200 || w.Header().Get("X-Deck-Job-Id") != "pdf-job-0001" {
			t.Fatalf("%s %s: %d %s", item.method, item.path, w.Code, w.Body.String())
		}
	}
	if len(paths) != 3 || paths[2] != "POST /media-worker/pdf/pdf-job-0001/cancel" {
		t.Fatalf("неверные worker routes: %v", paths)
	}
	for _, path := range []string{"/media/pdf/bad!id", "/media/pdf/pdf-job-0001/delete", "/media/pdf/pdf-job-0001/cancel/extra"} {
		r := httptest.NewRequest("GET", path, nil)
		r.Header.Set("Authorization", "Bearer tok")
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if w.Code != 404 {
			t.Fatalf("неизвестный route принят %s: %d", path, w.Code)
		}
	}
}
